#pragma once

// Hex-Rays 9.3 / 9.4 / 9.5+ runtime ABI handshake and bitfield offset adapter.
//
// In IDA 9.5, Hex-Rays changed two binary-level contracts:
//   1. `init_hexrays_plugin()` handshake magic bumped from 0x00DEC0DE00000005
//      to 0x00DEC0DE00000006.
//   2. `cexpr_t::m` widened from uint32 to uint64 and stores a BIT offset
//      (rather than a byte offset) whenever `EXFL_BITFIELD` (0x0400) is set.
//
// This header has zero IDA SDK dependencies so that version/offset logic can
// be unit-tested in host builds and reused identically inside IDA 9.3 - 9.5+.

#include <array>
#include <cstdint>
#include <optional>
#include <string_view>

namespace smartdiff::hexrays_abi {

inline constexpr std::int64_t kMagicPre95 = 0x00DEC0DE00000005LL;
inline constexpr std::int64_t kMagic95    = 0x00DEC0DE00000006LL;
inline constexpr std::uint32_t kExflBitfield95 = 0x0400U;

enum class DecompilerLayout : std::uint8_t {
    Unknown = 0,
    Pre95   = 1,
    V95     = 2,
};

struct KernelVersion {
    int major{0};
    int minor{0};
};

[[nodiscard]] inline constexpr int expected_handshake_reply(std::int64_t magic) noexcept {
    return static_cast<int>(magic >> 32);
}

[[nodiscard]] inline constexpr std::optional<KernelVersion>
parse_kernel_version(std::string_view text) noexcept {
    auto parse_int = [&text](int& out) noexcept -> bool {
        std::size_t digits = 0;
        int val = 0;
        while (digits < text.size() && digits < 4 &&
               text[digits] >= '0' && text[digits] <= '9') {
            val = val * 10 + (text[digits] - '0');
            ++digits;
        }
        text.remove_prefix(digits);
        out = val;
        return digits > 0;
    };

    KernelVersion ver{};
    if (!parse_int(ver.major) || text.empty() || text.front() != '.') {
        return std::nullopt;
    }
    text.remove_prefix(1);
    if (!parse_int(ver.minor)) {
        return std::nullopt;
    }
    return ver;
}

[[nodiscard]] inline constexpr bool
is_95_or_later(std::optional<KernelVersion> ver) noexcept {
    return ver.has_value() && (ver->major > 9 || (ver->major == 9 && ver->minor >= 5));
}

[[nodiscard]] inline constexpr std::array<std::int64_t, 2>
handshake_probe_order(std::optional<KernelVersion> ver) noexcept {
    if (is_95_or_later(ver)) {
        return {kMagic95, kMagicPre95};
    }
    return {kMagicPre95, kMagic95};
}

[[nodiscard]] inline constexpr DecompilerLayout
layout_for_accepted_magic(std::int64_t accepted_magic,
                          std::optional<KernelVersion> ver) noexcept {
    if (accepted_magic == kMagic95) {
        return DecompilerLayout::V95;
    }
    if (accepted_magic == kMagicPre95) {
        return is_95_or_later(ver) ? DecompilerLayout::V95 : DecompilerLayout::Pre95;
    }
    return DecompilerLayout::Unknown;
}

[[nodiscard]] inline constexpr std::uint64_t
normalize_member_byte_offset(std::uint64_t raw_m,
                             std::uint32_t exflags,
                             DecompilerLayout layout) noexcept {
    if (layout == DecompilerLayout::V95 && (exflags & kExflBitfield95) != 0U) {
        return raw_m / 8ULL;
    }
    return raw_m;
}

} // namespace smartdiff::hexrays_abi
