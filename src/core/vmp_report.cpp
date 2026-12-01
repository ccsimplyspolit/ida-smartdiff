#include <smartdiff/core/vmp_report.hpp>

#include <algorithm>
#include <charconv>
#include <format>
#include <sstream>

namespace smartdiff {

namespace {

std::size_t skip_ws(std::string_view s, std::size_t i) noexcept {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) ++i;
    return i;
}

bool parse_json_string(std::string_view s, std::size_t& pos, std::string* out) {
    pos = skip_ws(s, pos);
    if (pos >= s.size() || s[pos] != '"') return false;
    ++pos;
    std::string res;
    while (pos < s.size()) {
        const char c = s[pos++];
        if (c == '"') {
            *out = std::move(res);
            return true;
        }
        if (c == '\\' && pos < s.size()) {
            const char e = s[pos++];
            switch (e) {
                case 'n':  res.push_back('\n'); break;
                case 'r':  res.push_back('\r'); break;
                case 't':  res.push_back('\t'); break;
                case '\\': res.push_back('\\'); break;
                case '"':  res.push_back('"'); break;
                case '/':  res.push_back('/'); break;
                default:   res.push_back(e); break;
            }
        } else {
            res.push_back(c);
        }
    }
    return false;
}

std::size_t find_matching_delim(std::string_view s, std::size_t open_pos, char open_ch, char close_ch) noexcept {
    if (open_pos >= s.size() || s[open_pos] != open_ch) return std::string_view::npos;
    int depth = 0;
    bool in_str = false;
    for (std::size_t i = open_pos; i < s.size(); ++i) {
        const char c = s[i];
        if (in_str) {
            if (c == '\\' && i + 1 < s.size()) {
                ++i;
            } else if (c == '"') {
                in_str = false;
            }
            continue;
        }
        if (c == '"') {
            in_str = true;
        } else if (c == open_ch) {
            ++depth;
        } else if (c == close_ch) {
            --depth;
            if (depth == 0) return i;
        }
    }
    return std::string_view::npos;
}

std::string_view find_value_slice(std::string_view obj, std::string_view key) noexcept {
    const std::string needle = std::format("\"{}\"", key);
    std::size_t pos = 0;
    while (true) {
        pos = obj.find(needle, pos);
        if (pos == std::string_view::npos) return {};
        // Ensure we match an object property key (`:` after closing quote)
        std::size_t after = skip_ws(obj, pos + needle.size());
        if (after < obj.size() && obj[after] == ':') {
            pos = skip_ws(obj, after + 1);
            break;
        }
        pos += needle.size();
    }
    if (pos >= obj.size()) return {};
    if (obj[pos] == '"') {
        std::size_t end = pos + 1;
        while (end < obj.size()) {
            if (obj[end] == '\\' && end + 1 < obj.size()) {
                end += 2;
                continue;
            }
            if (obj[end] == '"') {
                return obj.substr(pos, end - pos + 1);
            }
            ++end;
        }
        return {};
    }
    if (obj[pos] == '{') {
        const auto close = find_matching_delim(obj, pos, '{', '}');
        return close == std::string_view::npos ? std::string_view{} : obj.substr(pos, close - pos + 1);
    }
    if (obj[pos] == '[') {
        const auto close = find_matching_delim(obj, pos, '[', ']');
        return close == std::string_view::npos ? std::string_view{} : obj.substr(pos, close - pos + 1);
    }
    std::size_t end = pos;
    while (end < obj.size() && obj[end] != ',' && obj[end] != '}' && obj[end] != ']' &&
           obj[end] != ' ' && obj[end] != '\t' && obj[end] != '\r' && obj[end] != '\n') {
        ++end;
    }
    return obj.substr(pos, end - pos);
}

std::string read_str_prop(std::string_view obj, std::string_view key) {
    auto slice = find_value_slice(obj, key);
    if (slice.size() < 2 || slice.front() != '"') return {};
    std::size_t pos = 0;
    std::string out;
    if (parse_json_string(slice, pos, &out)) return out;
    return {};
}

bool read_bool_prop(std::string_view obj, std::string_view key, bool def = false) noexcept {
    auto slice = find_value_slice(obj, key);
    if (slice == "true") return true;
    if (slice == "false") return false;
    return def;
}

std::int64_t read_i64_prop(std::string_view obj, std::string_view key, std::int64_t def = 0) noexcept {
    auto slice = find_value_slice(obj, key);
    if (slice.empty()) return def;
    std::int64_t val = def;
    auto [ptr, ec] = std::from_chars(slice.data(), slice.data() + slice.size(), val);
    return ec == std::errc{} ? val : def;
}

std::uint64_t parse_hex_or_dec_u64(std::string_view s) noexcept {
    if (s.empty()) return 0;
    if (s.starts_with("0x") || s.starts_with("0X")) s.remove_prefix(2);
    std::uint64_t v = 0;
    auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v, 16);
    return ec == std::errc{} ? v : 0;
}

std::vector<std::string_view> split_array_objects(std::string_view arr) {
    std::vector<std::string_view> items;
    if (arr.size() < 2 || arr.front() != '[') return items;
    std::size_t pos = 1;
    while (pos < arr.size()) {
        pos = skip_ws(arr, pos);
        if (pos >= arr.size() || arr[pos] == ']') break;
        if (arr[pos] == ',') { ++pos; continue; }
        if (arr[pos] == '{') {
            const auto close = find_matching_delim(arr, pos, '{', '}');
            if (close == std::string_view::npos) break;
            items.push_back(arr.substr(pos, close - pos + 1));
            pos = close + 1;
        } else {
            ++pos;
        }
    }
    return items;
}

std::vector<int> parse_int_array(std::string_view arr) {
    std::vector<int> out;
    if (arr.size() < 2 || arr.front() != '[') return out;
    std::size_t pos = 1;
    while (pos < arr.size()) {
        pos = skip_ws(arr, pos);
        if (pos >= arr.size() || arr[pos] == ']') break;
        if (arr[pos] == ',') { ++pos; continue; }
        std::size_t end = pos;
        while (end < arr.size() && (arr[end] == '-' || (arr[end] >= '0' && arr[end] <= '9'))) ++end;
        if (end > pos) {
            int val = 0;
            if (std::from_chars(arr.data() + pos, arr.data() + end, val).ec == std::errc{}) {
                out.push_back(val);
            }
            pos = end;
        } else {
            ++pos;
        }
    }
    return out;
}

std::vector<std::string> parse_str_array(std::string_view arr) {
    std::vector<std::string> out;
    if (arr.size() < 2 || arr.front() != '[') return out;
    std::size_t pos = 1;
    while (pos < arr.size()) {
        pos = skip_ws(arr, pos);
        if (pos >= arr.size() || arr[pos] == ']') break;
        if (arr[pos] == ',') { ++pos; continue; }
        if (arr[pos] == '"') {
            std::string item;
            if (!parse_json_string(arr, pos, &item)) break;
            out.push_back(std::move(item));
        } else {
            ++pos;
        }
    }
    return out;
}

} // namespace

bool parse_vmp_devirt_json(std::string_view json_text, VmpDevirtReport* out) {
    if (!out || json_text.find('{') == std::string_view::npos) {
        return false;
    }

    VmpDevirtReport rep{};
    rep.classified           = static_cast<std::size_t>(std::max<std::int64_t>(0, read_i64_prop(json_text, "classified")));
    rep.unknown              = static_cast<std::size_t>(std::max<std::int64_t>(0, read_i64_prop(json_text, "unknown")));
    rep.stream_ops           = static_cast<std::size_t>(std::max<std::int64_t>(0, read_i64_prop(json_text, "stream_ops")));
    rep.branch_points_probed = static_cast<std::size_t>(std::max<std::int64_t>(0, read_i64_prop(json_text, "branch_points_probed")));
    rep.alt_paths_discovered = static_cast<std::size_t>(std::max<std::int64_t>(0, read_i64_prop(json_text, "alt_paths_discovered")));
    rep.complete_ret         = read_bool_prop(json_text, "complete_ret", false);
    rep.rolling_key          = read_str_prop(json_text, "rolling_key");
    rep.l4_summary           = read_str_prop(json_text, "l4");
    rep.cfg_pseudo_c         = read_str_prop(json_text, "cfg_pseudo_c");

    const std::string_view ida_fn = find_value_slice(json_text, "ida_function");
    if (!ida_fn.empty()) {
        rep.vmenter_va  = parse_hex_or_dec_u64(read_str_prop(ida_fn, "vmenter_va"));
        rep.vmenter_rva = parse_hex_or_dec_u64(read_str_prop(ida_fn, "vmenter_rva"));
    }

    for (const auto blk_obj : split_array_objects(find_value_slice(json_text, "cfg_blocks"))) {
        VmpCfgBlockInfo b{};
        b.block_id        = static_cast<int>(read_i64_prop(blk_obj, "block_id"));
        b.entry_handler   = parse_hex_or_dec_u64(read_str_prop(blk_obj, "entry_handler"));
        b.entry_vip       = parse_hex_or_dec_u64(read_str_prop(blk_obj, "entry_vip"));
        b.op_count        = static_cast<std::size_t>(std::max<std::int64_t>(0, read_i64_prop(blk_obj, "op_count")));
        b.ends_with_ret   = read_bool_prop(blk_obj, "ends_with_ret", false);
        b.is_branch_point = read_bool_prop(blk_obj, "is_branch_point", false);
        b.is_alt_path     = read_bool_prop(blk_obj, "is_alt_path", false);
        b.succ_blocks     = parse_int_array(find_value_slice(blk_obj, "succ_blocks"));
        b.mnemonics       = parse_str_array(find_value_slice(blk_obj, "mnemonics"));
        rep.blocks.push_back(std::move(b));
    }

    for (const auto ed_obj : split_array_objects(find_value_slice(json_text, "cfg_edges"))) {
        VmpCfgEdgeInfo e{};
        e.from_block   = static_cast<int>(read_i64_prop(ed_obj, "from_block", -1));
        e.to_block     = static_cast<int>(read_i64_prop(ed_obj, "to_block", -1));
        e.from_handler = parse_hex_or_dec_u64(read_str_prop(ed_obj, "from_handler"));
        e.to_handler   = parse_hex_or_dec_u64(read_str_prop(ed_obj, "to_handler"));
        e.kind         = read_str_prop(ed_obj, "kind");
        rep.edges.push_back(std::move(e));
    }

    const auto op_objs = split_array_objects(find_value_slice(json_text, "ops"));
    const std::size_t cap = std::min<std::size_t>(op_objs.size(), 48);
    for (std::size_t i = 0; i < cap; ++i) {
        const auto obj = op_objs[i];
        const std::int64_t idx = read_i64_prop(obj, "i", static_cast<std::int64_t>(i));
        const std::string op = read_str_prop(obj, "op");
        const std::string h  = read_str_prop(obj, "handler");
        const std::string dec = read_str_prop(obj, "fetch_dec");
        std::string line = std::format("[{:02d}] {} @ {}", idx, op, h);
        if (!dec.empty()) line += std::format(" imm={}", dec);
        rep.op_summary_lines.push_back(std::move(line));
    }

    if (rep.blocks.empty() && rep.stream_ops == 0 && rep.vmenter_va == 0) {
        return false;
    }
    *out = std::move(rep);
    return true;
}

std::string format_vmp_ida_comment(const VmpDevirtReport& r) {
    std::ostringstream oss;
    oss << "[SmartDiff / VMPLift] VMENTER=0x" << std::hex << r.vmenter_va
        << " (RVA=0x" << r.vmenter_rva << ")" << std::dec
        << " | complete_ret=" << (r.complete_ret ? "true" : "false")
        << " | blocks=" << r.blocks.size()
        << " edges=" << r.edges.size()
        << " alt_paths=" << r.alt_paths_discovered
        << " ops=" << r.stream_ops
        << " (classified=" << r.classified << ", unknown=" << r.unknown << ")";
    if (!r.l4_summary.empty()) {
        oss << "\nL4: " << r.l4_summary;
    }
    for (const auto& ed : r.edges) {
        oss << "\n  CFG: bb_" << ed.from_block << " -> "
            << (ed.to_block >= 0 ? ("bb_" + std::to_string(ed.to_block)) : "RET")
            << " [" << ed.kind << "] (0x" << std::hex << ed.from_handler
            << " -> 0x" << ed.to_handler << ")" << std::dec;
    }
    return oss.str();
}

std::string format_vmp_viewer_text(const VmpDevirtReport& r) {
    std::ostringstream oss;
    oss << "=== SmartDiff VMPLift Bridge Report ===\n";
    oss << format_vmp_ida_comment(r) << "\n";
    if (!r.rolling_key.empty()) {
        oss << "Rolling Key: " << r.rolling_key << "\n";
    }
    if (!r.blocks.empty()) {
        oss << "\n--- Recovered CFG Basic Blocks (" << r.blocks.size() << ") ---\n";
        for (const auto& b : r.blocks) {
            oss << "  bb_" << b.block_id
                << " handler=0x" << std::hex << b.entry_handler
                << " vip=0x" << b.entry_vip << std::dec
                << " ops=" << b.op_count
                << (b.is_alt_path ? " [alt_path]" : "")
                << (b.ends_with_ret ? " [RET]" : "")
                << "\n";
        }
    }
    if (!r.cfg_pseudo_c.empty()) {
        oss << "\n--- Recovered Multi-Path Pseudo-C ---\n" << r.cfg_pseudo_c << "\n";
    }
    if (!r.op_summary_lines.empty()) {
        oss << "\n--- Lifted VM Ops (sample) ---\n";
        for (const auto& l : r.op_summary_lines) {
            oss << "  " << l << "\n";
        }
    }
    return oss.str();
}

} // namespace smartdiff
