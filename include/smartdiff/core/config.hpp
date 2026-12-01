#pragma once

#include <string>
#include <string_view>

namespace smartdiff {

struct SmartDiffConfig {
    // Matching & migration thresholds
    double auto_apply_threshold{0.90};
    double review_threshold{0.70};
    double min_margin{0.04};

    // Update-instead-of-overwrite workflow settings
    bool intercept_dll_updates{true};
    bool auto_update_without_prompt{false};
    bool backup_old_idb{true};
    bool auto_build_sdiff_on_open{true};
    bool auto_save_sdiff_on_close{true};

    // Granular migration toggles
    bool migrate_types{true};
    bool migrate_names{true};
    bool migrate_prototypes{true};
    bool migrate_comments{true};
    bool migrate_lvars{true};
    bool migrate_globals{true};
    bool migrate_bookmarks{true};
    bool overwrite_existing_user_names{false};

    // Analysis & deobfuscation enhancements
    bool enable_microcode_deobf{true};
    bool match_obfuscated_rtti_structurally{true};
    bool match_mutated_functions_normalized{true};
    std::string vmplift_exe_path{};

    // Optional on-demand LLM advisor (invoked only on button press in Review UI)
    bool        llm_enabled{false};
    std::string llm_endpoint_url{"https://api.openai.com/v1/chat/completions"};
    std::string llm_api_key_env{"OPENAI_API_KEY"};
    std::string llm_model{"gpt-4.1-mini"};

    [[nodiscard]] std::string to_json() const;
    static bool from_json(std::string_view json_text, SmartDiffConfig* out);

    [[nodiscard]] static std::string default_config_path();
    static SmartDiffConfig load_or_default(std::string_view path = {});
    bool save(std::string_view path = {}) const;
};

} // namespace smartdiff
