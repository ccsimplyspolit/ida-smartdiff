#pragma once

#include <smartdiff/core/model.hpp>

#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace smartdiff {

// Detect well-known algorithmic & domain idioms from constants, strings, and imports
// (used both for instant semantic search queries and Stage 4 semantic matching).
[[nodiscard]] std::vector<std::string> detect_algorithmic_idioms(
    std::span<const std::uint64_t> constants,
    std::span<const std::string> imports,
    std::span<const std::string> strings,
    std::span<const FieldAccessSig> field_accesses);

// Build compact #PTN v1 provenance summary string (inspired by 19h/ida-codedump)
[[nodiscard]] std::string build_ptn_summary(const FunctionRecord& fn);

// Tokenize pseudocode / comments / identifiers for FTS5 semantic indexing
[[nodiscard]] std::string normalize_pseudocode_for_fts(std::string_view pseudocode,
                                                       std::string_view func_name,
                                                       std::span<const std::string> idioms);

// Compute similarity over struct field offsets & vtable call slots
[[nodiscard]] double field_layout_similarity(
    std::span<const FieldAccessSig> a,
    std::span<const FieldAccessSig> b) noexcept;

// Compute similarity over rare constants, strings, and imported APIs
[[nodiscard]] double constants_and_calls_similarity(
    const FunctionRecord& a,
    const FunctionRecord& b);

// Generate concise human-readable explanation of structural changes between matched functions
[[nodiscard]] std::string explain_structural_delta(
    const FunctionRecord& old_fn,
    const FunctionRecord& new_fn);

} // namespace smartdiff
