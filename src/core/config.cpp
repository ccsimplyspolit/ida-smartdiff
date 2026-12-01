#include <smartdiff/core/config.hpp>

#include <charconv>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <fstream>
#include <sstream>

namespace smartdiff {

namespace {

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

std::string trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.remove_suffix(1);
    }
    return std::string(s);
}

std::string extract_raw_field(std::string_view json, std::string_view key) {
    const std::string needle = std::format("\"{}\"", key);
    auto pos = json.find(needle);
    if (pos == std::string_view::npos) return {};
    pos = json.find(':', pos + needle.size());
    if (pos == std::string_view::npos) return {};
    ++pos;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')) {
        ++pos;
    }
    if (pos >= json.size()) return {};
    if (json[pos] == '"') {
        ++pos;
        std::string val;
        while (pos < json.size() && json[pos] != '"') {
            if (json[pos] == '\\' && pos + 1 < json.size()) {
                ++pos;
                switch (json[pos]) {
                    case 'n': val.push_back('\n'); break;
                    case 'r': val.push_back('\r'); break;
                    case 't': val.push_back('\t'); break;
                    default:  val.push_back(json[pos]); break;
                }
            } else {
                val.push_back(json[pos]);
            }
            ++pos;
        }
        return val;
    }
    std::size_t end = pos;
    while (end < json.size() && json[end] != ',' && json[end] != '}' && json[end] != '\r' && json[end] != '\n') {
        ++end;
    }
    return trim(json.substr(pos, end - pos));
}

void read_bool(std::string_view json, std::string_view key, bool& target) {
    auto v = extract_raw_field(json, key);
    if (v == "true" || v == "1") target = true;
    else if (v == "false" || v == "0") target = false;
}

void read_double(std::string_view json, std::string_view key, double& target) {
    auto v = extract_raw_field(json, key);
    if (v.empty()) return;
    try {
        target = std::stod(v);
    } catch (...) {
    }
}

void read_string(std::string_view json, std::string_view key, std::string& target) {
    const std::string needle = std::format("\"{}\"", key);
    if (json.find(needle) != std::string_view::npos) {
        target = extract_raw_field(json, key);
    }
}

} // namespace

std::string SmartDiffConfig::to_json() const {
    return std::format(
        "{{\n"
        "  \"auto_apply_threshold\": {:.4f},\n"
        "  \"review_threshold\": {:.4f},\n"
        "  \"min_margin\": {:.4f},\n"
        "  \"intercept_dll_updates\": {},\n"
        "  \"auto_update_without_prompt\": {},\n"
        "  \"backup_old_idb\": {},\n"
        "  \"auto_build_sdiff_on_open\": {},\n"
        "  \"auto_save_sdiff_on_close\": {},\n"
        "  \"migrate_types\": {},\n"
        "  \"migrate_names\": {},\n"
        "  \"migrate_prototypes\": {},\n"
        "  \"migrate_comments\": {},\n"
        "  \"migrate_lvars\": {},\n"
        "  \"migrate_globals\": {},\n"
        "  \"migrate_bookmarks\": {},\n"
        "  \"overwrite_existing_user_names\": {},\n"
        "  \"enable_microcode_deobf\": {},\n"
        "  \"match_obfuscated_rtti_structurally\": {},\n"
        "  \"match_mutated_functions_normalized\": {},\n"
        "  \"vmplift_exe_path\": \"{}\",\n"
        "  \"llm_enabled\": {},\n"
        "  \"llm_endpoint_url\": \"{}\",\n"
        "  \"llm_api_key_env\": \"{}\",\n"
        "  \"llm_model\": \"{}\"\n"
        "}}\n",
        auto_apply_threshold,
        review_threshold,
        min_margin,
        intercept_dll_updates,
        auto_update_without_prompt,
        backup_old_idb,
        auto_build_sdiff_on_open,
        auto_save_sdiff_on_close,
        migrate_types,
        migrate_names,
        migrate_prototypes,
        migrate_comments,
        migrate_lvars,
        migrate_globals,
        migrate_bookmarks,
        overwrite_existing_user_names,
        enable_microcode_deobf,
        match_obfuscated_rtti_structurally,
        match_mutated_functions_normalized,
        json_escape(vmplift_exe_path),
        llm_enabled,
        json_escape(llm_endpoint_url),
        json_escape(llm_api_key_env),
        json_escape(llm_model));
}

bool SmartDiffConfig::from_json(std::string_view json_text, SmartDiffConfig* out) {
    if (!out || json_text.find('{') == std::string_view::npos) {
        return false;
    }
    SmartDiffConfig cfg = *out;
    read_double(json_text, "auto_apply_threshold", cfg.auto_apply_threshold);
    read_double(json_text, "review_threshold", cfg.review_threshold);
    read_double(json_text, "min_margin", cfg.min_margin);
    read_bool(json_text, "intercept_dll_updates", cfg.intercept_dll_updates);
    read_bool(json_text, "auto_update_without_prompt", cfg.auto_update_without_prompt);
    read_bool(json_text, "backup_old_idb", cfg.backup_old_idb);
    read_bool(json_text, "auto_build_sdiff_on_open", cfg.auto_build_sdiff_on_open);
    read_bool(json_text, "auto_save_sdiff_on_close", cfg.auto_save_sdiff_on_close);
    read_bool(json_text, "migrate_types", cfg.migrate_types);
    read_bool(json_text, "migrate_names", cfg.migrate_names);
    read_bool(json_text, "migrate_prototypes", cfg.migrate_prototypes);
    read_bool(json_text, "migrate_comments", cfg.migrate_comments);
    read_bool(json_text, "migrate_lvars", cfg.migrate_lvars);
    read_bool(json_text, "migrate_globals", cfg.migrate_globals);
    read_bool(json_text, "migrate_bookmarks", cfg.migrate_bookmarks);
    read_bool(json_text, "overwrite_existing_user_names", cfg.overwrite_existing_user_names);
    read_bool(json_text, "enable_microcode_deobf", cfg.enable_microcode_deobf);
    read_bool(json_text, "match_obfuscated_rtti_structurally", cfg.match_obfuscated_rtti_structurally);
    read_bool(json_text, "match_mutated_functions_normalized", cfg.match_mutated_functions_normalized);
    read_string(json_text, "vmplift_exe_path", cfg.vmplift_exe_path);
    read_bool(json_text, "llm_enabled", cfg.llm_enabled);
    read_string(json_text, "llm_endpoint_url", cfg.llm_endpoint_url);
    read_string(json_text, "llm_api_key_env", cfg.llm_api_key_env);
    read_string(json_text, "llm_model", cfg.llm_model);
    *out = std::move(cfg);
    return true;
}

std::string SmartDiffConfig::default_config_path() {
    namespace fs = std::filesystem;
    if (const char* idausr = std::getenv("IDAUSR"); idausr && *idausr) {
        return (fs::path(idausr) / "plugins" / "smartdiff_config.json").string();
    }
#ifdef _WIN32
    if (const char* appdata = std::getenv("APPDATA"); appdata && *appdata) {
        return (fs::path(appdata) / "Hex-Rays" / "IDA Pro" / "plugins" / "smartdiff_config.json").string();
    }
#else
    if (const char* home = std::getenv("HOME"); home && *home) {
        return (fs::path(home) / ".idapro" / "plugins" / "smartdiff_config.json").string();
    }
#endif
    return "smartdiff_config.json";
}

SmartDiffConfig SmartDiffConfig::load_or_default(std::string_view path) {
    SmartDiffConfig cfg{};
    const std::string target = path.empty() ? default_config_path() : std::string(path);
    std::ifstream ifs(target, std::ios::binary);
    if (!ifs) {
        return cfg;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    (void)from_json(oss.str(), &cfg);
    return cfg;
}

bool SmartDiffConfig::save(std::string_view path) const {
    namespace fs = std::filesystem;
    const fs::path target = path.empty() ? fs::path(default_config_path()) : fs::path(path);
    std::error_code ec;
    if (target.has_parent_path()) {
        fs::create_directories(target.parent_path(), ec);
    }
    std::ofstream ofs(target, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        return false;
    }
    const std::string text = to_json();
    ofs.write(text.data(), static_cast<std::streamsize>(text.size()));
    return ofs.good();
}

} // namespace smartdiff
