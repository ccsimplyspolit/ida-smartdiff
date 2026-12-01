#pragma once

#include <smartdiff/core/model.hpp>

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace smartdiff {

// Cryptographic & non-cryptographic digests (self-contained, zero external deps)
[[nodiscard]] std::string compute_md5_hex(std::span<const std::uint8_t> data);
[[nodiscard]] std::string compute_sha256_hex(std::span<const std::uint8_t> data);
[[nodiscard]] PeHeaderDigest parse_pe_buffer_digest(std::span<const std::uint8_t> file_bytes);
[[nodiscard]] PeHeaderDigest compute_file_pe_digest(std::string_view file_path);

// Fast 128-bit mixing hash (XXH3-inspired dual-lane 64-bit avalanche)
[[nodiscard]] std::array<std::uint64_t, 2> hash128_bytes(std::span<const std::uint8_t> data,
                                                         std::uint64_t seed = 0) noexcept;

// Build automatic x86-64 relocation mask over raw instruction bytes when explicit fixups are absent:
// masks E8/E9 rel32, 0F 80..8F rel32, RIP-relative ModRM ([rip + disp32]), and 64-bit imagebase immediates.
[[nodiscard]] std::vector<std::uint8_t> build_x64_reloc_mask(
    std::span<const std::uint8_t> code,
    std::uint64_t image_base = 0,
    std::uint64_t image_size = 0);

// Compute relocation-invariant 128-bit hash: Hash128(normalized_bytes || mask_bytes)
// Mask byte: 0xFF = keep byte, 0x00 = relocation/displacement wildcard (zeroed in normalized stream).
[[nodiscard]] std::array<std::uint64_t, 2> compute_reloc_masked_hash(
    std::span<const std::uint8_t> raw_bytes,
    std::span<const std::uint8_t> keep_mask);

// Structural FNV-1a shape hash over instruction token sequence
[[nodiscard]] std::uint64_t compute_insn_shape_hash(std::span<const InsnToken> tokens) noexcept;

// Mutation-resilient normalized core hash: strips zero-operand flag/nop noise,
// cancels adjacent involution pairs, and ignores register-width/REX churn.
[[nodiscard]] std::uint64_t compute_normalized_mutation_hash(std::span<const InsnToken> tokens) noexcept;

// 2-round Weisfeiler-Lehman graph hash + topological MD-Index over CFG
[[nodiscard]] std::uint64_t compute_cfg_wl2_hash(
    std::span<const BasicBlockSummary> blocks,
    std::span<const std::pair<std::uint32_t, std::uint32_t>> edges);

[[nodiscard]] double compute_md_index(
    std::span<const BasicBlockSummary> blocks,
    std::span<const std::pair<std::uint32_t, std::uint32_t>> edges) noexcept;

// 2048-bit Sparse Distributed Representation (SDR) encoding & hardware POPCNT similarity
[[nodiscard]] std::array<std::uint64_t, 32> compute_function_sdr(
    std::span<const InsnToken> tokens,
    std::span<const FieldAccessSig> field_accesses,
    std::span<const std::uint64_t> rare_constants,
    std::span<const std::string> import_calls,
    std::span<const std::string> string_refs);

[[nodiscard]] double sdr_jaccard_similarity(
    const std::array<std::uint64_t, 32>& a,
    const std::array<std::uint64_t, 32>& b) noexcept;

} // namespace smartdiff
