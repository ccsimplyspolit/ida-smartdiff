#pragma once

#include <smartdiff/core/config.hpp>
#include <smartdiff/core/model.hpp>

#include <string>

namespace smartdiff {

struct LlmDiffVerdict {
    bool        ok{false};
    bool        is_same_function{false};
    double      confidence{0.0};
    std::string summary;
    std::string error_message;
};

class LlmAdvisor {
public:
    // Build rigorous #PTN + pseudocode differential prompt (can also be copied to clipboard offline)
    [[nodiscard]] static std::string build_diff_prompt(
        const FunctionRecord& old_fn,
        const FunctionRecord& new_fn,
        const FunctionMatch& candidate_match);

    // Execute optional on-demand HTTPS request to OpenAI-compatible / Ollama endpoint
    [[nodiscard]] static LlmDiffVerdict query_endpoint(
        const SmartDiffConfig& config,
        const FunctionRecord& old_fn,
        const FunctionRecord& new_fn,
        const FunctionMatch& candidate_match);

    // Parse an LLM response payload into a structured verdict without false positives
    [[nodiscard]] static bool parse_verdict_text(
        std::string_view response_body,
        LlmDiffVerdict* out);
};

} // namespace smartdiff
