#include <atomic>
#include <filesystem>
#include <format>
#include <fstream>
#include <mutex>
#include <sstream>
#include <unordered_map>
#include <vector>

#include <smartdiff/core/process_utils.hpp>
#include <smartdiff/ida/vmp_bridge.hpp>
#include <smartdiff/ida/hexrays_abi.hpp>

#include <pro.h>
#include <ida.hpp>
#include <bytes.hpp>
#include <funcs.hpp>
#include <hexrays.hpp>
#include <kernwin.hpp>
#include <lines.hpp>
#include <nalt.hpp>
#include <netnode.hpp>

#if defined(SMARTDIFF_HAS_IDAX)
#include <ida/bookmark.hpp>
#include <ida/ui.hpp>
#endif

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace smartdiff::ida_glue {

namespace {

constexpr const char* kVmpNetnodeName = "$ smartdiff.vmp";
constexpr uchar       kVmpBlobTag     = 'V';

std::mutex g_vmp_mutex;
std::unordered_map<ea_t, VmpDevirtReport> g_vmp_cache;
std::atomic<bool> g_vmp_hr_hooked{false};

bool ensure_hr_for_vmp() noexcept {
    if (get_hexdsp() != nullptr) return true;
    char kver[32] = {};
    const ssize_t klen = get_kernel_version(kver, sizeof(kver));
    const auto parsed = klen > 0 ? hexrays_abi::parse_kernel_version(kver) : std::nullopt;
    for (const std::int64_t magic : hexrays_abi::handshake_probe_order(parsed)) {
        hexdsp_t* dummy = nullptr;
        if (callui(ui_broadcast, magic, &dummy, 0).i == hexrays_abi::expected_handshake_reply(magic) &&
            get_hexdsp() != nullptr) {
            return true;
        }
    }
    return false;
}

std::string json_escape_str(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

std::string make_minimal_vmp_json(const VmpDevirtReport& r) {
    return std::format(
        "{{\"classified\":{},\"unknown\":{},\"stream_ops\":{},\"rolling_key\":\"{}\","
        "\"complete_ret\":{},\"branch_points_probed\":{},\"alt_paths_discovered\":{},"
        "\"l4\":\"{}\",\"cfg_pseudo_c\":\"{}\","
        "\"ida_function\":{{\"vmenter_va\":\"0x{:X}\",\"vmenter_rva\":\"0x{:X}\","
        "\"block_count\":{},\"edge_count\":{},\"complete_ret\":{}}}}}",
        r.classified, r.unknown, r.stream_ops, json_escape_str(r.rolling_key),
        r.complete_ret ? "true" : "false", r.branch_points_probed, r.alt_paths_discovered,
        json_escape_str(r.l4_summary), json_escape_str(r.cfg_pseudo_c),
        r.vmenter_va, r.vmenter_rva, r.blocks.size(), r.edges.size(),
        r.complete_ret ? "true" : "false");
}

void store_vmp_report_for_ea(ea_t ea, const VmpDevirtReport& rep, std::string_view raw_json) {
    if (ea == BADADDR) return;
    {
        std::lock_guard<std::mutex> lk(g_vmp_mutex);
        g_vmp_cache[ea] = rep;
    }
    const std::string payload = raw_json.empty() ? make_minimal_vmp_json(rep) : std::string(raw_json);
    if (!payload.empty() && payload.size() <= 4U * 1024U * 1024U) {
        netnode node(kVmpNetnodeName, 0, true);
        if (node != BADNODE) {
            node.setblob(payload.data(), payload.size(), ea, kVmpBlobTag);
        }
    }
}

bool load_vmp_report_for_ea(ea_t ea, VmpDevirtReport* out) {
    if (ea == BADADDR || !out) return false;
    {
        std::lock_guard<std::mutex> lk(g_vmp_mutex);
        if (auto it = g_vmp_cache.find(ea); it != g_vmp_cache.end()) {
            *out = it->second;
            return true;
        }
    }
    netnode node(kVmpNetnodeName, 0, false);
    if (node == BADNODE) return false;
    const size_t sz = node.blobsize(ea, kVmpBlobTag);
    if (sz == 0 || sz > 4U * 1024U * 1024U) return false;
    std::string blob(sz, '\0');
    size_t read_sz = sz;
    if (node.getblob(blob.data(), &read_sz, ea, kVmpBlobTag) == nullptr || read_sz == 0) {
        return false;
    }
    blob.resize(read_sz);
    VmpDevirtReport rep{};
    if (!parse_vmp_devirt_json(blob, &rep)) return false;
    {
        std::lock_guard<std::mutex> lk(g_vmp_mutex);
        g_vmp_cache[ea] = rep;
    }
    *out = std::move(rep);
    return true;
}

std::vector<std::string> split_lines(const std::string& text) {
    std::vector<std::string> lines;
    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(std::move(line));
    }
    return lines;
}

ssize_t idaapi vmp_hexrays_cb(void* /*ud*/, hexrays_event_t event, va_list va) {
    if (event != hxe_func_printed) return 0;
    cfunc_t* cfunc = va_arg(va, cfunc_t*);
    if (!cfunc || cfunc->entry_ea == BADADDR) return 0;

    VmpDevirtReport rep{};
    if (!load_vmp_report_for_ea(cfunc->entry_ea, &rep)) return 0;
    if (rep.cfg_pseudo_c.empty() && rep.blocks.empty()) return 0;

    auto append_cmt = [&](const std::string& s) {
        qstring line;
        line.sprnt(COLSTR("// %s", SCOLOR_AUTOCMT), s.c_str());
        cfunc->sv.push_back(simpleline_t(line));
    };

    cfunc->sv.push_back(simpleline_t(qstring("")));
    append_cmt(std::format(
        "================ SmartDiff VMPLift Recovered CFG (blocks={}, edges={}, complete_ret={}) ================",
        rep.blocks.size(), rep.edges.size(), rep.complete_ret ? "true" : "false"));
    if (!rep.rolling_key.empty()) {
        append_cmt(std::format("rolling_key={} | alt_paths={} | {}",
                               rep.rolling_key, rep.alt_paths_discovered, rep.l4_summary));
    }
    if (!rep.cfg_pseudo_c.empty()) {
        for (const auto& l : split_lines(rep.cfg_pseudo_c)) {
            append_cmt(l);
        }
    }
    append_cmt("========================================================================================================");
    return 0;
}

bool read_file_text(const std::filesystem::path& p, std::string* out) {
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    *out = oss.str();
    return true;
}

} // namespace

bool VmpBridge::install_hexrays_hook() noexcept {
    if (g_vmp_hr_hooked.load(std::memory_order_relaxed)) return true;
    if (!ensure_hr_for_vmp()) return false;
    if (install_hexrays_callback(vmp_hexrays_cb, nullptr)) {
        g_vmp_hr_hooked.store(true, std::memory_order_relaxed);
        return true;
    }
    return false;
}

void VmpBridge::remove_hexrays_hook() noexcept {
    if (!g_vmp_hr_hooked.exchange(false, std::memory_order_relaxed)) return;
    if (get_hexdsp() != nullptr) {
        remove_hexrays_callback(vmp_hexrays_cb, nullptr);
    }
}

bool VmpBridge::has_report_for_ea(ea_t ea) {
    VmpDevirtReport tmp{};
    return load_vmp_report_for_ea(ea, &tmp);
}

VmpImportSummary VmpBridge::import_devirt_report(
    const VmpDevirtReport& report,
    ea_t target_ea_override,
    bool show_viewer,
    std::string_view raw_json) {
    VmpImportSummary sum{};
    const ea_t base = get_imagebase();
    ea_t target_ea = target_ea_override;
    if (target_ea == BADADDR && report.vmenter_rva != 0 && base != BADADDR) {
        target_ea = base + static_cast<ea_t>(report.vmenter_rva);
    } else if (target_ea == BADADDR && report.vmenter_va != 0) {
        target_ea = static_cast<ea_t>(report.vmenter_va);
    }

    if (target_ea == BADADDR || !is_mapped(target_ea)) {
        func_t* cur = get_func(get_screen_ea());
        if (cur) target_ea = cur->start_ea;
    }

    sum.target_ea = target_ea;
    sum.blocks_imported = report.blocks.size();
    sum.edges_imported = report.edges.size();

    if (target_ea != BADADDR) {
        store_vmp_report_for_ea(target_ea, report, raw_json);
        (void)install_hexrays_hook();

        if (func_t* pfn = get_func(target_ea)) {
            const std::string cmt = format_vmp_ida_comment(report);
            set_func_cmt(pfn, cmt.c_str(), true);
        } else {
            const std::string cmt = format_vmp_ida_comment(report);
            set_cmt(target_ea, cmt.c_str(), true);
        }

#if defined(SMARTDIFF_HAS_IDAX)
        if (is_mapped(target_ea)) {
            const std::string bm = std::format(
                "SmartDiff VMP: blocks={} edges={} complete_ret={}",
                report.blocks.size(), report.edges.size(), report.complete_ret ? "true" : "false");
            (void)ida::bookmark::set(static_cast<ida::Address>(target_ea), bm);
        }
#endif
    }

    if (show_viewer) {
        const std::string body = format_vmp_viewer_text(report);
        auto lines = split_lines(body);
#if defined(SMARTDIFF_HAS_IDAX)
        if (auto viewer = ida::ui::create_custom_viewer("SmartDiff VMPLift CFG", lines)) {
            (void)ida::ui::show_widget(*viewer, {.position = ida::ui::DockPosition::Tab});
        } else {
            for (const auto& l : lines) msg("%s\n", l.c_str());
        }
#else
        for (const auto& l : lines) msg("%s\n", l.c_str());
#endif
    }

    sum.ok = true;
    sum.message = std::format("Imported {} CFG blocks / {} edges (complete_ret={}) -> 0x{:X}",
                              sum.blocks_imported, sum.edges_imported,
                              report.complete_ret ? "true" : "false",
                              static_cast<unsigned long long>(target_ea));
    return sum;
}

VmpImportSummary VmpBridge::import_devirt_file(
    const std::string& json_path,
    ea_t target_ea_override,
    bool show_viewer) {
    VmpImportSummary sum{};
    std::string text;
    if (!read_file_text(std::filesystem::path(json_path), &text)) {
        sum.message = "Cannot open devirt.json: " + json_path;
        return sum;
    }
    VmpDevirtReport rep{};
    if (!parse_vmp_devirt_json(text, &rep)) {
        sum.message = "Failed to parse VMPLift devirt.json: " + json_path;
        return sum;
    }
    return import_devirt_report(rep, target_ea_override, show_viewer, text);
}

bool VmpBridge::import_devirt_file_dialog(const SmartDiffConfig& /*config*/) {
    const char* chosen = ask_file(false, "*.json", "Select VMPLift devirt.json to import into current IDB");
    if (!chosen || !*chosen) {
        return false;
    }
    const auto sum = import_devirt_file(chosen, BADADDR, true);
    if (!sum.ok) {
        warning("SmartDiff VMP Bridge: %s", sum.message.c_str());
        return false;
    }
    msg("[SmartDiff VMP] %s\n", sum.message.c_str());
    return true;
}

bool VmpBridge::lift_current_function(const SmartDiffConfig& config) {
    if (config.vmplift_exe_path.empty() || !std::filesystem::exists(config.vmplift_exe_path)) {
        warning("SmartDiff: Configured vmp-lift.exe not found at '%s'.\nUpdate path in SmartDiff Settings.",
                config.vmplift_exe_path.c_str());
        return false;
    }

    const ea_t cur_ea = get_screen_ea();
    func_t* pfn = get_func(cur_ea);
    const ea_t vmenter_ea = pfn ? pfn->start_ea : cur_ea;
    if (vmenter_ea == BADADDR) {
        warning("SmartDiff: Place cursor on a VMENTER / VM function first.");
        return false;
    }

    char input_buf[QMAXPATH] = {};
    if (get_input_file_path(input_buf, sizeof(input_buf)) <= 0 || !std::filesystem::exists(input_buf)) {
        warning("SmartDiff: Cannot locate original input binary on disk for vmp-lift.");
        return false;
    }

    const auto out_dir = std::filesystem::temp_directory_path() /
                         std::format("smartdiff_vmplift_{:X}", static_cast<unsigned long long>(vmenter_ea));
    std::error_code ec;
    std::filesystem::create_directories(out_dir, ec);

#ifdef _WIN32
    const std::string cmd = std::format(
        "{} devirt {} --vmenter 0x{:X} --max-handlers 128 --out-dir {}",
        quote_win32_arg(config.vmplift_exe_path),
        quote_win32_arg(input_buf),
        static_cast<unsigned long long>(vmenter_ea),
        quote_win32_arg(out_dir.string()));
    std::vector<char> cmd_buf(cmd.begin(), cmd.end());
    cmd_buf.push_back('\0');

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessA(config.vmplift_exe_path.c_str(), cmd_buf.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        warning("SmartDiff: Failed launching vmp-lift.exe (error=%lu).", GetLastError());
        return false;
    }
    const DWORD wait_rc = WaitForSingleObject(pi.hProcess, 45000);
    DWORD exit_code = 1;
    if (wait_rc == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &exit_code);
    } else {
        TerminateProcess(pi.hProcess, 1);
    }
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    if (wait_rc != WAIT_OBJECT_0) {
        warning("SmartDiff: vmp-lift timed out after 45s.");
        return false;
    }
#else
    warning("SmartDiff: On-demand vmp-lift execution is currently supported on Windows x64.");
    return false;
#endif

    const auto devirt_json = out_dir / "devirt.json";
    if (!std::filesystem::exists(devirt_json)) {
        warning("SmartDiff: vmp-lift finished (exit=%lu) without producing devirt.json.", exit_code);
        return false;
    }
    const auto sum = import_devirt_file(devirt_json.string(), vmenter_ea, true);
    if (!sum.ok) {
        warning("SmartDiff: %s", sum.message.c_str());
        return false;
    }
    msg("[SmartDiff VMP] %s\n", sum.message.c_str());
    return true;
}

} // namespace smartdiff::ida_glue
