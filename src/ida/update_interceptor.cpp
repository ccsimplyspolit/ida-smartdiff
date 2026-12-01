#include <smartdiff/ida/update_interceptor.hpp>

#include <smartdiff/core/cascade_matcher.hpp>
#include <smartdiff/core/fingerprint.hpp>
#include <smartdiff/core/process_utils.hpp>
#include <smartdiff/ida/migrator.hpp>
#include <smartdiff/ida/snapshot_collector.hpp>
#include <smartdiff/ida/ui_panels.hpp>

#include <pro.h>
#include <ida.hpp>
#include <auto.hpp>
#include <diskio.hpp>
#include <kernwin.hpp>
#include <loader.hpp>

#ifdef _WIN32
#include <windows.h>
#endif

#include <ctime>
#include <filesystem>
#include <format>
#include <fstream>

namespace smartdiff::ida_glue {

namespace {

std::string pending_job_file_for(std::string_view binary_path) {
    return std::string(binary_path) + ".sdiff.pending";
}

std::string find_sibling_cli_executable() {
    namespace fs = std::filesystem;
    if (const char* usr = std::getenv("IDAUSR"); usr && *usr) {
        const auto p1 = fs::path(usr) / "plugins" / "SmartDiff" / "smartdiff_cli.exe";
        if (fs::exists(p1)) return p1.string();
        const auto p2 = fs::path(usr) / "plugins" / "smartdiff_cli.exe";
        if (fs::exists(p2)) return p2.string();
    }
#ifdef _WIN32
    if (const char* app = std::getenv("APPDATA"); app && *app) {
        const auto p1 = fs::path(app) / "Hex-Rays" / "IDA Pro" / "plugins" / "SmartDiff" / "smartdiff_cli.exe";
        if (fs::exists(p1)) return p1.string();
        const auto p2 = fs::path(app) / "Hex-Rays" / "IDA Pro" / "plugins" / "smartdiff_cli.exe";
        if (fs::exists(p2)) return p2.string();
    }
#endif
    const auto p3 = fs::path(idadir("plugins")) / "smartdiff_cli.exe";
    if (fs::exists(p3)) return p3.string();
    return "smartdiff_cli.exe";
}

} // namespace

void UpdateSessionState::ensure_active_index(bool force_rebuild) {
    const std::string idb_path = current_idb_database_path();
    const std::string bin_path = current_idb_input_path();
    const std::string ref_path = !bin_path.empty() ? bin_path : idb_path;
    if (ref_path.empty()) return;

    const std::string sdiff_path = SdiffStore::sidecar_path_for(ref_path);

    if (!force_rebuild && index_ready && active_store.is_open()) {
        return;
    }

    if (!force_rebuild && std::filesystem::exists(sdiff_path)) {
        PeHeaderDigest cached_dig{};
        if (SdiffStore::probe_digest(sdiff_path, &cached_dig) &&
            cached_dig.md5_hex == current_idb_input_md5() &&
            active_store.open(sdiff_path, false) &&
            active_store.load_snapshot(&active_snapshot)) {
            index_ready = true;
            return;
        }
    }

    show_wait_box("HIDECANCEL\nSmartDiff: Building instant hybrid semantic + RTTI/schema index...");
    active_snapshot = collect_current_idb_snapshot();
    if (active_store.open(sdiff_path, false)) {
        (void)active_store.save_snapshot(active_snapshot);
        index_ready = true;
    }
    hide_wait_box();
    msg("[SmartDiff] Indexed %zu functions and %zu RTTI/Schema classes -> %s\n",
        active_snapshot.functions.size(), active_snapshot.schemas.size(), sdiff_path.c_str());
}

void UpdateSessionState::save_active_sidecar() {
    const std::string bin_path = current_idb_input_path();
    const std::string idb_path = current_idb_database_path();
    const std::string ref_path = !bin_path.empty() ? bin_path : idb_path;
    if (ref_path.empty()) return;

    const std::string sdiff_path = SdiffStore::sidecar_path_for(ref_path);
    active_snapshot = collect_current_idb_snapshot();
    if (active_store.open(sdiff_path, false)) {
        (void)active_store.save_snapshot(active_snapshot);
        index_ready = true;
    }
}

UpdateInterceptor::UpdateInterceptor(UpdateSessionState* state)
    : state_(state) {}

std::string UpdateInterceptor::archive_existing_idb(
    std::string_view i64_path,
    std::uint32_t old_pe_timestamp) {
    namespace fs = std::filesystem;
    const fs::path src{std::string(i64_path)};
    if (!fs::exists(src)) return {};

    std::time_t now = std::time(nullptr);
    std::tm tmv{};
#ifdef _WIN32
    localtime_s(&tmv, &now);
#else
    localtime_r(&now, &tmv);
#endif
    char ts_buf[32] = {};
    std::strftime(ts_buf, sizeof(ts_buf), "%Y%m%d_%H%M%S", &tmv);

    const std::string stem = src.stem().string();
    const std::string ext  = src.extension().string();
    const fs::path dst = src.parent_path() /
                         std::format("{}.{}_{:08X}.bak{}", stem, ts_buf, old_pe_timestamp, ext);

    std::error_code ec;
    fs::rename(src, dst, ec);
    if (ec) {
        fs::copy_file(src, dst, fs::copy_options::overwrite_existing, ec);
        if (!ec) fs::remove(src, ec);
    }
    return ec ? std::string{} : dst.string();
}

bool UpdateInterceptor::export_unopened_idb_via_cli(
    std::string_view old_i64_path,
    std::string_view out_sdiff_path) {
#ifdef _WIN32
    const std::string cli = find_sibling_cli_executable();
    std::string cmd = std::format("{} export {} -o {}",
                                  quote_win32_arg(cli),
                                  quote_win32_arg(old_i64_path),
                                  quote_win32_arg(out_sdiff_path));
    std::vector<char> cmd_buf(cmd.begin(), cmd.end());
    cmd_buf.push_back('\0');
    const char* app_name = std::filesystem::exists(cli) ? cli.c_str() : nullptr;

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessA(app_name, cmd_buf.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        return false;
    }
    const DWORD wait_rc = WaitForSingleObject(pi.hProcess, 120'000);
    DWORD exit_code = 1;
    if (wait_rc == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &exit_code);
    } else {
        TerminateProcess(pi.hProcess, 1);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return wait_rc == WAIT_OBJECT_0 && exit_code == 0 && std::filesystem::exists(std::string(out_sdiff_path));
#else
    (void)old_i64_path;
    (void)out_sdiff_path;
    return false;
#endif
}

bool UpdateInterceptor::prepare_binary_path_before_open(std::string_view dll_path) {
    namespace fs = std::filesystem;
    if (!state_ || !state_->config.intercept_dll_updates || dll_path.empty()) return false;

    const fs::path bin_p{std::string(dll_path)};
    if (bin_p.extension() == ".i64" || bin_p.extension() == ".idb" || !fs::exists(bin_p)) {
        return false;
    }

    const fs::path old_i64 = fs::path(std::string(dll_path) + ".i64");
    const std::string sdiff_path = SdiffStore::sidecar_path_for(dll_path);
    if (!fs::exists(old_i64) && !fs::exists(sdiff_path)) {
        return false;
    }

    const PeHeaderDigest new_dig = compute_file_pe_digest(dll_path);
    if (!new_dig.valid) return false;

    PeHeaderDigest old_dig{};
    bool have_sdiff = SdiffStore::probe_digest(sdiff_path, &old_dig);

    if (have_sdiff && !old_dig.sha256_hex.empty() && old_dig.sha256_hex == new_dig.sha256_hex) {
        return false; // Same exact binary, normal open
    }

    // Confirm with user (unless full auto-mode is enabled)
    if (!UiPanels::ask_update_confirmation(dll_path, old_dig, new_dig, &state_->config)) {
        return false;
    }

    // Ensure donor `.sdiff` exists before moving `old_i64` out of the way
    const std::string donor_sdiff = std::string(dll_path) + ".donor.sdiff";
    if (have_sdiff) {
        std::error_code ec;
        fs::copy_file(sdiff_path, donor_sdiff, fs::copy_options::overwrite_existing, ec);
    } else if (fs::exists(old_i64)) {
        show_wait_box("HIDECANCEL\nSmartDiff: Exporting symbols & types from previous .i64...");
        const bool ok = export_unopened_idb_via_cli(old_i64.string(), donor_sdiff);
        hide_wait_box();
        if (!ok) {
            warning("SmartDiff: Could not export unopened .i64 via smartdiff_cli.exe.\n"
                    "Open the old .i64 once to save its .sdiff snapshot first.");
            return false;
        }
    }

    // Archive old .i64 safely so IDA creates a clean new .i64 without overwriting!
    if (state_->config.backup_old_idb && fs::exists(old_i64)) {
        const std::string bak = archive_existing_idb(old_i64.string(), old_dig.pe_timestamp);
        if (!bak.empty()) {
            msg("[SmartDiff] Archived previous database -> %s\n", bak.c_str());
        }
    }

    // Record pending migration job for `on_auto_analysis_complete()`
    std::ofstream ofs(pending_job_file_for(dll_path), std::ios::binary | std::ios::trunc);
    ofs << donor_sdiff;
    return true;
}

bool UpdateInterceptor::handle_smart_open_dialog() {
    const char* picked = ask_file(false, "*.dll;*.exe;*.so;*.dylib",
                                  "SmartDiff: Select Binary to Open or Smart-Update");
    if (!picked || !*picked) return false;

    const std::string target_dll(picked);
    (void)prepare_binary_path_before_open(target_dll);

    // Spawn a clean IDA session on the prepared binary if a DB is already open, or let user open it
#ifdef _WIN32
    char ida_exe[MAX_PATH] = {};
    if (GetModuleFileNameA(nullptr, ida_exe, MAX_PATH) > 0) {
        std::string cmd = std::format("{} {}", quote_win32_arg(ida_exe), quote_win32_arg(target_dll));
        std::vector<char> cmd_buf(cmd.begin(), cmd.end());
        cmd_buf.push_back('\0');
        STARTUPINFOA si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (CreateProcessA(ida_exe, cmd_buf.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return true;
        }
    }
#endif
    return false;
}

void UpdateInterceptor::on_database_inited(bool is_new_database) {
    if (!state_) return;
    state_->pending_migration_checked = false;
    state_->index_ready = false;

    if (is_new_database || !state_->config.intercept_dll_updates) return;

    // Detect when analyst opened existing `foo.dll.i64` while `foo.dll` on disk has ALREADY been updated!
    const std::string bin_path = current_idb_input_path();
    const std::string idb_md5  = current_idb_input_md5();
    if (bin_path.empty() || idb_md5.empty() || !std::filesystem::exists(bin_path)) return;

    const PeHeaderDigest disk_dig = compute_file_pe_digest(bin_path);
    if (!disk_dig.valid || disk_dig.md5_hex == idb_md5) return;

    PeHeaderDigest old_dig{};
    old_dig.valid = true;
    old_dig.md5_hex = idb_md5;

    msg("[SmartDiff] Detected updated binary on disk (%s): IDB MD5=%s vs Disk MD5=%s\n",
        bin_path.c_str(), idb_md5.c_str(), disk_dig.md5_hex.c_str());

    if (!UiPanels::ask_update_confirmation(bin_path, old_dig, disk_dig, &state_->config)) {
        return;
    }

    // Snapshot currently open old IDB directly in RAM (<250 ms) and write donor .sdiff!
    show_wait_box("HIDECANCEL\nSmartDiff: Capturing snapshot of old IDB before reloading updated binary...");
    const BinarySnapshot old_snap = collect_current_idb_snapshot();
    const std::string donor_sdiff = bin_path + ".donor.sdiff";
    {
        SdiffStore donor_store;
        if (donor_store.open(donor_sdiff, false)) {
            (void)donor_store.save_snapshot(old_snap);
        }
    }
    hide_wait_box();

    // Flush current IDB, write pending marker, and launch fresh IDA on the updated DLL after archiving!
    const std::string cur_idb = current_idb_database_path();
    save_database(cur_idb.c_str(), 0);

    {
        std::ofstream ofs(pending_job_file_for(bin_path), std::ios::binary | std::ios::trunc);
        ofs << donor_sdiff;
    }

    // Copy current IDB to `.bak.i64` now, and instruct a helper cmd or user reload
    if (state_->config.backup_old_idb && !cur_idb.empty()) {
        namespace fs = std::filesystem;
        std::time_t now = std::time(nullptr);
        std::tm tmv{};
#ifdef _WIN32
        localtime_s(&tmv, &now);
#else
        localtime_r(&now, &tmv);
#endif
        char ts_buf[32] = {};
        std::strftime(ts_buf, sizeof(ts_buf), "%Y%m%d_%H%M%S", &tmv);
        const fs::path src{cur_idb};
        const fs::path bak = src.parent_path() / std::format("{}.{}.bak{}", src.stem().string(), ts_buf, src.extension().string());
        std::error_code ec;
        fs::copy_file(src, bak, fs::copy_options::overwrite_existing, ec);
        msg("[SmartDiff] Saved backup of old database -> %s\n", bak.string().c_str());

#ifdef _WIN32
        // Spawn background helper that waits for this IDA instance to exit, removes old .i64,
        // and opens fresh binary. Paths are passed via environment variables (never interpolated
        // into shell code) so filenames containing quotes, `$`, backticks, or `;` cannot inject commands.
        char ida_exe[MAX_PATH] = {};
        if (GetModuleFileNameA(nullptr, ida_exe, MAX_PATH) > 0) {
            const std::string pid_str = std::to_string(GetCurrentProcessId());
            SetEnvironmentVariableA("SMARTDIFF_WAIT_PID", pid_str.c_str());
            SetEnvironmentVariableA("SMARTDIFF_CUR_IDB",  cur_idb.c_str());
            SetEnvironmentVariableA("SMARTDIFF_IDA_EXE",  ida_exe);
            SetEnvironmentVariableA("SMARTDIFF_BIN_PATH", bin_path.c_str());

            static constexpr const char kStaticPsCmd[] =
                "powershell.exe -NoProfile -WindowStyle Hidden -Command "
                "\"Wait-Process -Id ([int]$env:SMARTDIFF_WAIT_PID) -ErrorAction SilentlyContinue; "
                "Remove-Item -LiteralPath $env:SMARTDIFF_CUR_IDB -Force -ErrorAction SilentlyContinue; "
                "Start-Process -FilePath $env:SMARTDIFF_IDA_EXE -ArgumentList @($env:SMARTDIFF_BIN_PATH)\"";
            std::vector<char> ps_buf(kStaticPsCmd, kStaticPsCmd + sizeof(kStaticPsCmd));

            STARTUPINFOA si{};
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi{};
            if (CreateProcessA(nullptr, ps_buf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                qexit(0);
            }
        }
#endif
    }
}

void UpdateInterceptor::on_auto_analysis_complete() {
    if (!state_ || state_->pending_migration_checked) return;
    state_->pending_migration_checked = true;

    const std::string bin_path = current_idb_input_path();
    if (!bin_path.empty()) {
        const std::string pending_file = pending_job_file_for(bin_path);
        if (std::filesystem::exists(pending_file)) {
            std::string donor_sdiff;
            {
                std::ifstream ifs(pending_file, std::ios::binary);
                std::getline(ifs, donor_sdiff);
            }
            std::error_code ec;
            std::filesystem::remove(pending_file, ec);

            if (!donor_sdiff.empty() && std::filesystem::exists(donor_sdiff)) {
                run_interactive_donor_diff(donor_sdiff);
                return;
            }
        }
    }

    if (state_->config.auto_build_sdiff_on_open) {
        state_->ensure_active_index(false);
    }
}

void UpdateInterceptor::run_interactive_donor_diff(std::string_view donor_path) {
    if (!state_) return;

    std::string chosen_path(donor_path);
    if (chosen_path.empty()) {
        const char* f = ask_file(false, "*.sdiff;*.i64",
                                 "SmartDiff: Select Donor Snapshot (.sdiff) or Database (.i64)");
        if (!f || !*f) return;
        chosen_path = f;
    }

    std::string sdiff_to_load = chosen_path;
    if (chosen_path.ends_with(".i64") || chosen_path.ends_with(".idb")) {
        const std::string candidate_sidecar = SdiffStore::sidecar_path_for(chosen_path);
        if (std::filesystem::exists(candidate_sidecar)) {
            sdiff_to_load = candidate_sidecar;
        } else {
            sdiff_to_load = chosen_path + ".sdiff";
            show_wait_box("HIDECANCEL\nSmartDiff: Exporting donor .i64 via headless idalib...");
            const bool ok = export_unopened_idb_via_cli(chosen_path, sdiff_to_load);
            hide_wait_box();
            if (!ok) {
                warning("SmartDiff: Failed to export donor .i64.\n"
                        "Open the donor .i64 in IDA once to generate its .sdiff index.");
                return;
            }
        }
    }

    SdiffStore donor_store;
    if (!donor_store.open(sdiff_to_load, true) || !donor_store.load_snapshot(&state_->donor_snapshot)) {
        warning("SmartDiff: Could not load donor snapshot from:\n%s", sdiff_to_load.c_str());
        return;
    }

    show_wait_box("HIDECANCEL\nSmartDiff: Running 5-stage parallel C++23 cascade diff & migrating symbols...");
    state_->active_snapshot = collect_current_idb_snapshot();

    CascadeMatcher matcher(state_->config);
    state_->last_diff_report = matcher.run(state_->donor_snapshot, state_->active_snapshot);

    const MigrationSummary mig = Migrator::apply_matches(
        state_->donor_snapshot,
        state_->active_snapshot,
        state_->last_diff_report.auto_apply,
        state_->config,
        "SmartDiff: Auto-Migrate");

    // Re-index active DB after applying migrated symbols so search immediately knows the new names!
    state_->save_active_sidecar();
    hide_wait_box();

    msg("[SmartDiff] Diff completed in %.1f ms | Auto-applied: %zu funcs (types=%zu, names=%zu, protos=%zu, cmts=%zu, lvars=%zu) | Needs Review: %zu\n",
        state_->last_diff_report.elapsed_ms,
        state_->last_diff_report.auto_apply.size(),
        mig.types_imported,
        mig.names_applied,
        mig.prototypes_applied,
        mig.comments_applied,
        mig.lvars_applied,
        state_->last_diff_report.needs_review.size());

    if (!state_->last_diff_report.needs_review.empty()) {
        UiPanels::show_review_chooser(state_);
    } else {
        info("SmartDiff: Migration complete in %.1f ms!\n"
             "Auto-migrated %zu functions and %zu types (>= %.0f%% threshold).\n"
             "Use Edit -> Undo (Ctrl+Z) at any time to revert.",
             state_->last_diff_report.elapsed_ms,
             mig.names_applied,
             mig.types_imported,
             state_->config.auto_apply_threshold * 100.0);
    }
}

} // namespace smartdiff::ida_glue
