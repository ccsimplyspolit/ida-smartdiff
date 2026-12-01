#pragma once

#include <array>
#include <compare>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace smartdiff {

struct PeHeaderDigest {
    bool          valid{false};
    bool          is_pe{false};
    bool          is_64bit{true};
    std::uint32_t pe_timestamp{0};
    std::uint32_t size_of_image{0};
    std::uint64_t image_base{0};
    std::uint64_t file_size{0};
    std::string   md5_hex;     // Uppercase or lowercase normalized lowercase 32-char hex
    std::string   sha256_hex;  // Lowercase 64-char hex
};

struct FieldAccessSig {
    std::uint32_t byte_offset{0};
    std::uint8_t  access_size{0};
    bool          is_write{false};
    bool          is_vcall{false};

    auto operator<=>(const FieldAccessSig&) const = default;
};

struct RvaComment {
    std::uint32_t func_offset{0}; // Offset from function start
    bool          repeatable{false};
    std::string   text;
};

enum class LvarLocationKind : std::uint8_t {
    None     = 0,
    Register = 1,
    Stack    = 2,
};

struct PortableLvar {
    LvarLocationKind kind{LvarLocationKind::None};
    std::int32_t     reg_id{0};
    std::int64_t     stack_offset{0};
    std::uint32_t    def_func_offset{0};
    std::string      name;
    std::string      type_decl;
};

struct PortableBookmark {
    std::uint64_t rva{0};
    std::string   description;
};

struct GlobalDataRecord {
    std::uint64_t rva{0};
    std::string   name;
    std::string   type_decl;
    std::string   comment;
    bool          is_vtable{false};
};

struct TypeRecord {
    std::uint32_t            ordinal{0};
    std::string              name;
    std::string              c_declaration; // Full parsable C declaration ending with ';'
    std::vector<std::string> dependencies;  // Referenced struct/union/enum/typedef names
};

enum class SchemaKind : std::uint8_t {
    MsvcRtti         = 0,
    ItaniumRtti      = 1,
    EngineSchema     = 2,
    SynthesizedLayout = 3,
};

struct SchemaField {
    std::string   name;
    std::string   type_name;
    std::uint32_t byte_offset{0};
    std::uint32_t byte_size{0};
};

struct SchemaClass {
    SchemaKind                     kind{SchemaKind::MsvcRtti};
    std::string                    module_scope;
    std::string                    class_name;
    std::vector<std::string>       base_classes;
    std::uint64_t                  vtable_rva{0};
    std::uint32_t                  size_bytes{0};
    std::vector<std::uint64_t>     vtable_method_rvas;
    std::vector<SchemaField>       fields;

    [[nodiscard]] std::string render_c_struct() const;
};

struct BasicBlockSummary {
    std::uint32_t rel_start{0};
    std::uint32_t byte_size{0};
    std::uint16_t insn_count{0};
    std::uint16_t terminator_kind{0}; // 0=fallthrough, 1=cond_jmp, 2=uncond_jmp, 3=ret, 4=call_term, 5=switch
    std::uint64_t insn_shape_hash{0};
};

struct InsnToken {
    std::uint16_t opcode_cat{0};
    std::uint16_t mnemonic_id{0};
    std::uint8_t  op0_kind{0};
    std::uint8_t  op1_kind{0};
    std::uint8_t  op2_kind{0};
    std::uint8_t  width_bytes{0};
};

struct CallSiteEdge {
    std::uint32_t call_func_offset{0};
    std::uint32_t callee_id{0};
};

struct VtableSlotAnchor {
    std::string   class_name;
    std::uint32_t vtable_index{0};
    std::uint32_t slot_index{0};
};

struct FunctionRecord {
    std::uint32_t id{0};
    std::uint64_t rva{0};
    std::uint32_t size_bytes{0};
    std::uint32_t insn_count{0};
    std::uint32_t bb_count{0};
    std::uint32_t edge_count{0};
    bool          is_user_named{false};
    bool          is_exported{false};
    bool          is_library_or_thunk{false};

    // Multi-stage structural & vector hashes
    std::array<std::uint64_t, 2>  reloc_masked_hash{};
    std::uint64_t                 shape_hash{0};
    std::uint64_t                 cfg_wl2_hash{0};
    std::uint64_t                 normalized_body_hash{0};
    double                        md_index{0.0};
    std::array<std::uint64_t, 32> sdr_bits{}; // 2048-bit Sparse Distributed Representation

    // Domain, semantic, and layout features
    std::optional<VtableSlotAnchor> vtable_anchor;
    std::vector<std::string>        string_refs;
    std::vector<std::string>        import_calls;
    std::vector<std::string>        idiom_tags;
    std::vector<std::uint64_t>      rare_constants;
    std::vector<FieldAccessSig>     field_accesses;
    std::vector<CallSiteEdge>       callees;

    // User annotations & search corpus
    std::string                   name;
    std::string                   demangled_name;
    std::string                   prototype_decl;
    std::string                   comment_regular;
    std::string                   comment_repeatable;
    std::string                   ptn_summary;
    std::string                   pseudocode_text;
    std::vector<RvaComment>       line_comments;
    std::vector<PortableLvar>     lvars;
};

struct BinarySnapshot {
    std::uint32_t                  schema_version{2};
    std::string                    module_name;
    std::string                    input_path;
    std::string                    arch_name{"x86_64"};
    std::uint32_t                  bitness{64};
    PeHeaderDigest                 pe_digest;
    std::string                    created_iso8601;

    std::vector<TypeRecord>        types;
    std::vector<SchemaClass>       schemas;
    std::vector<GlobalDataRecord>  globals;
    std::vector<PortableBookmark>  bookmarks;
    std::vector<FunctionRecord>    functions;

    [[nodiscard]] const FunctionRecord* find_by_id(std::uint32_t id) const noexcept;
    [[nodiscard]] const FunctionRecord* find_by_rva(std::uint64_t rva) const noexcept;
};

enum class MatchStage : std::uint8_t {
    DomainAnchor         = 0,
    ExactRelocMasked     = 1,
    CfgWlShape           = 2,
    CallgraphPropagation = 3,
    SemanticLayoutSdr    = 4,
    LlmVerified          = 5,
};

[[nodiscard]] constexpr std::string_view stage_name(MatchStage stage) noexcept {
    switch (stage) {
        case MatchStage::DomainAnchor:         return "Anchor";
        case MatchStage::ExactRelocMasked:     return "ExactPIC";
        case MatchStage::CfgWlShape:           return "CFG+WL2";
        case MatchStage::CallgraphPropagation: return "CallGraph";
        case MatchStage::SemanticLayoutSdr:    return "Semantic+SDR";
        case MatchStage::LlmVerified:          return "LLM";
    }
    return "Unknown";
}

struct FunctionMatch {
    std::uint32_t old_func_id{0};
    std::uint32_t new_func_id{0};
    std::uint64_t old_rva{0};
    std::uint64_t new_rva{0};
    double        score{0.0};
    double        second_best_score{0.0};
    double        margin{0.0};
    MatchStage    stage{MatchStage::SemanticLayoutSdr};
    std::int64_t  delta_size{0};
    std::int64_t  delta_bbs{0};
    std::string   old_name;
    std::string   new_current_name;
    std::string   reason;
    std::string   structural_delta;
};

struct DiffReport {
    double                        elapsed_ms{0.0};
    std::array<std::size_t, 6>    stage_counts{};
    std::vector<FunctionMatch>    auto_apply;
    std::vector<FunctionMatch>    needs_review;
    std::vector<std::uint32_t>    unmatched_old_ids;
    std::vector<std::uint32_t>    unmatched_new_ids;
};

[[nodiscard]] bool is_meaningful_function_name(std::string_view name) noexcept;
[[nodiscard]] std::vector<std::uint8_t> serialize_snapshot(const BinarySnapshot& snap);
[[nodiscard]] bool deserialize_snapshot(std::span<const std::uint8_t> data, BinarySnapshot* out);

} // namespace smartdiff
