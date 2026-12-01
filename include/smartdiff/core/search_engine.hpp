#pragma once

#include <smartdiff/core/model.hpp>
#include <smartdiff/core/sdiff_store.hpp>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace smartdiff {

enum class SearchHitKind : std::uint8_t {
    SemanticFunction = 0,
    SimilarFunction  = 1,
    FieldOffsetFunc  = 2,
    SchemaClassHit   = 3,
    SchemaFieldHit   = 4,
};

struct SearchHit {
    SearchHitKind kind{SearchHitKind::SemanticFunction};
    std::uint32_t func_id{0};
    std::uint64_t rva{0};
    double        score{0.0};
    std::string   title;     // Function name or Class::field
    std::string   subtitle;  // Idioms / PTN summary / C struct preview
    std::string   c_decl;    // Ready-to-import C struct declaration for Schema hits
};

class SearchEngine {
public:
    // Unified query supporting:
    //   - Semantic / code search: "crc32 checksum", "aes encrypt", "http header"
    //   - Struct offset search:   "offset:+0x148", "offset:0x148", "vcall:+0x28"
    //   - Multi-offset layout:    "layout:+0x18,+0x40,+0x48"
    //   - Schema / RTTI search:   "schema:Entity", "rtti:Player", "field:m_iHealth"
    [[nodiscard]] static std::vector<SearchHit> query(
        const SdiffStore& store,
        std::string_view raw_query,
        std::size_t limit = 100);

    // Find top-K semantically & structurally similar functions in-memory (<5 ms)
    [[nodiscard]] static std::vector<SearchHit> find_similar_functions(
        const BinarySnapshot& snap,
        std::uint32_t target_func_id,
        std::size_t top_k = 25);
};

} // namespace smartdiff
