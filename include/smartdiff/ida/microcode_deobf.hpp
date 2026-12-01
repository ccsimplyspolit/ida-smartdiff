#pragma once

#include <atomic>
#include <cstdint>

namespace smartdiff::ida_glue {

// Native Hex-Rays 9.3 - 9.5+ microcode deobfuscation handlers (`optinsn_t` + `optblock_t`).
// Safe to construct even when Hex-Rays is unavailable; `install()` probes via the
// version-adaptive ABI handshake (`0x00DEC0DE00000006` / `0x00DEC0DE00000005`).
class MicrocodeDeobfManager {
public:
    MicrocodeDeobfManager() noexcept = default;
    ~MicrocodeDeobfManager();

    MicrocodeDeobfManager(const MicrocodeDeobfManager&) = delete;
    MicrocodeDeobfManager& operator=(const MicrocodeDeobfManager&) = delete;

    // Idempotent: installs `optinsn_t` and `optblock_t` if Hex-Rays is loaded and
    // sets runtime activation state. Safe to call both at plugin init and after DB init.
    bool install(bool enabled) noexcept;
    void set_enabled(bool enabled) noexcept;
    [[nodiscard]] bool is_installed() const noexcept { return installed_; }
    [[nodiscard]] bool is_enabled() const noexcept { return enabled_.load(std::memory_order_relaxed); }

    void uninstall() noexcept;

    [[nodiscard]] std::uint64_t insn_simplifications() const noexcept {
        return insn_rewrites_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] std::uint64_t block_simplifications() const noexcept {
        return block_rewrites_.load(std::memory_order_relaxed);
    }

private:
    bool                       installed_{false};
    std::atomic<bool>          enabled_{false};
    std::atomic<std::uint64_t> insn_rewrites_{0};
    std::atomic<std::uint64_t> block_rewrites_{0};

    struct Impl;
    Impl* impl_{nullptr};
};

} // namespace smartdiff::ida_glue
