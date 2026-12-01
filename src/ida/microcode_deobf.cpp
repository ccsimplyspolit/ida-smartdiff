#include <smartdiff/ida/microcode_deobf.hpp>
#include <smartdiff/ida/hexrays_abi.hpp>

#include <pro.h>
#include <ida.hpp>
#include <kernwin.hpp>
#include <hexrays.hpp>

#include <algorithm>
#include <atomic>
#include <functional>

namespace smartdiff::ida_glue {

namespace {

bool ensure_hr_for_microcode() noexcept {
    if (get_hexdsp() != nullptr) {
        return true;
    }
    char kver[32] = {};
    const ssize_t klen = get_kernel_version(kver, sizeof(kver));
    const auto parsed = klen > 0 ? hexrays_abi::parse_kernel_version(kver) : std::nullopt;
    for (const std::int64_t magic : hexrays_abi::handshake_probe_order(parsed)) {
        hexdsp_t* dummy = nullptr;
        if (callui(ui_broadcast, magic, &dummy, 0).i == hexrays_abi::expected_handshake_reply(magic) &&
            get_hexdsp() != nullptr) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] const minsn_t* as_sub(const mop_t& op, mcode_t code) noexcept {
    if (op.t == mop_d && op.d != nullptr && op.d->opcode == code) {
        return op.d;
    }
    return nullptr;
}

[[nodiscard]] bool mop_has_side_effects(const mop_t& op) noexcept {
    if (op.t == mop_f) return true;
    if (op.t == mop_d && op.d != nullptr) {
        return op.d->has_side_effects(true) || op.d->contains_call(true);
    }
    return false;
}

[[nodiscard]] bool same_pure_mop(const mop_t& a, const mop_t& b) noexcept {
    if (a.t == mop_z || b.t == mop_z) return false;
    if (a.size != b.size || a.size <= 0) return false;
    if (mop_has_side_effects(a) || mop_has_side_effects(b)) return false;
    return a.equal_mops(b, 0);
}

[[nodiscard]] bool unordered_pair_match(const mop_t& a1, const mop_t& a2,
                                        const mop_t& b1, const mop_t& b2) noexcept {
    return (same_pure_mop(a1, b1) && same_pure_mop(a2, b2)) ||
           (same_pure_mop(a1, b2) && same_pure_mop(a2, b1));
}

[[nodiscard]] std::uint64_t width_mask(int size_bytes) noexcept {
    if (size_bytes <= 0 || size_bytes >= 8) return ~0ULL;
    return (1ULL << (static_cast<unsigned>(size_bytes) * 8U)) - 1ULL;
}

[[nodiscard]] bool is_all_ones_const(const mop_t& op) noexcept {
    if (op.size <= 0 || op.size > 8) return false;
    uint64 val = 0;
    if (!op.is_constant(&val, false)) return false;
    const std::uint64_t mask = width_mask(op.size);
    return (val & mask) == mask;
}

// Extract (X & Y) from (2 * (X & Y)), ((X & Y) << 1), or ((X & Y) + (X & Y)).
[[nodiscard]] const minsn_t* match_twice_and(const mop_t& op) noexcept {
    if (const minsn_t* shl = as_sub(op, m_shl)) {
        if (shl->r.is_one()) {
            if (const minsn_t* inner = as_sub(shl->l, m_and)) return inner;
        }
    }
    if (const minsn_t* mul = as_sub(op, m_mul)) {
        if (mul->r.is_equal_to(2, false)) {
            if (const minsn_t* inner = as_sub(mul->l, m_and)) return inner;
        }
        if (mul->l.is_equal_to(2, false)) {
            if (const minsn_t* inner = as_sub(mul->r, m_and)) return inner;
        }
    }
    if (const minsn_t* add = as_sub(op, m_add)) {
        if (const minsn_t* l_and = as_sub(add->l, m_and);
            l_and != nullptr && as_sub(add->r, m_and) != nullptr &&
            same_pure_mop(add->l, add->r)) {
            return l_and;
        }
    }
    return nullptr;
}

// Match (~X & Y) and return pointers to X (negated operand) and Y (direct operand).
[[nodiscard]] bool match_not_x_and_y(const mop_t& op, const mop_t*& x_out, const mop_t*& y_out) noexcept {
    const minsn_t* mand = as_sub(op, m_and);
    if (!mand) return false;
    if (const minsn_t* nb_l = as_sub(mand->l, m_bnot)) {
        x_out = &nb_l->l;
        y_out = &mand->r;
        return !mop_has_side_effects(*x_out) && !mop_has_side_effects(*y_out);
    }
    if (const minsn_t* nb_r = as_sub(mand->r, m_bnot)) {
        x_out = &nb_r->l;
        y_out = &mand->l;
        return !mop_has_side_effects(*x_out) && !mop_has_side_effects(*y_out);
    }
    return false;
}

bool simplify_single_minsn(minsn_t* ins) {
    if (!ins || ins->has_side_effects(false) || ins->contains_call(true)) {
        return false;
    }

    auto replace_with_mov_mop = [&](mop_t src) -> bool {
        if (src.t == mop_z || src.size <= 0) return false;
        ins->opcode = m_mov;
        ins->l = std::move(src);
        ins->r.erase();
        return true;
    };

    auto replace_with_const = [&](std::uint64_t val, int width) -> bool {
        if (width <= 0 || width > 8) return false;
        ins->opcode = m_mov;
        ins->l.make_number(val & width_mask(width), width, ins->ea);
        ins->r.erase();
        return true;
    };

    auto replace_binary = [&](mcode_t new_op, mop_t new_l, mop_t new_r) -> bool {
        if (new_l.t == mop_z || new_r.t == mop_z || new_l.size != new_r.size) return false;
        ins->opcode = new_op;
        ins->l = std::move(new_l);
        ins->r = std::move(new_r);
        return true;
    };

    // 1. Unary involutions: ~~X -> X, -(-X) -> X
    if (ins->opcode == m_bnot) {
        if (const minsn_t* inner = as_sub(ins->l, m_bnot);
            inner != nullptr && inner->l.size == ins->l.size) {
            return replace_with_mov_mop(inner->l);
        }
        // De Morgan: ~(~A & ~B) -> A | B, ~(~A | ~B) -> A & B
        if (const minsn_t* inner_and = as_sub(ins->l, m_and)) {
            const minsn_t* na = as_sub(inner_and->l, m_bnot);
            const minsn_t* nb = as_sub(inner_and->r, m_bnot);
            if (na && nb && na->l.size == nb->l.size && na->l.size == ins->l.size &&
                !mop_has_side_effects(na->l) && !mop_has_side_effects(nb->l)) {
                return replace_binary(m_or, na->l, nb->l);
            }
        }
        if (const minsn_t* inner_or = as_sub(ins->l, m_or)) {
            const minsn_t* na = as_sub(inner_or->l, m_bnot);
            const minsn_t* nb = as_sub(inner_or->r, m_bnot);
            if (na && nb && na->l.size == nb->l.size && na->l.size == ins->l.size &&
                !mop_has_side_effects(na->l) && !mop_has_side_effects(nb->l)) {
                return replace_binary(m_and, na->l, nb->l);
            }
        }
        return false;
    }

    if (ins->opcode == m_neg) {
        if (const minsn_t* inner = as_sub(ins->l, m_neg);
            inner != nullptr && inner->l.size == ins->l.size) {
            return replace_with_mov_mop(inner->l);
        }
        return false;
    }

    if (ins->l.t == mop_z || ins->r.t == mop_z || ins->l.size != ins->r.size || ins->l.size <= 0) {
        return false;
    }

    const int width = ins->l.size;

    // 2. Identity & self-cancellation rules (opaque/mutated register noise)
    switch (ins->opcode) {
        case m_xor:
            if (same_pure_mop(ins->l, ins->r)) return replace_with_const(0, width);
            if (ins->r.is_zero()) return replace_with_mov_mop(ins->l);
            if (ins->l.is_zero()) return replace_with_mov_mop(ins->r);
            // (X | Y) ^ (X & Y) -> X ^ Y (still XOR, canonicalize leaves) -> check sub-forms:
            // (X ^ ~X) -> -1
            if (const minsn_t* nb = as_sub(ins->r, m_bnot); nb && same_pure_mop(ins->l, nb->l)) {
                return replace_with_const(~0ULL, width);
            }
            if (const minsn_t* nb = as_sub(ins->l, m_bnot); nb && same_pure_mop(ins->r, nb->l)) {
                return replace_with_const(~0ULL, width);
            }
            break;

        case m_sub:
            if (same_pure_mop(ins->l, ins->r)) return replace_with_const(0, width);
            if (ins->r.is_zero()) return replace_with_mov_mop(ins->l);
            // MBA: (X | Y) - (X & Y) -> X ^ Y
            if (const minsn_t* lor = as_sub(ins->l, m_or)) {
                if (const minsn_t* rand = as_sub(ins->r, m_and)) {
                    if (unordered_pair_match(lor->l, lor->r, rand->l, rand->r)) {
                        return replace_binary(m_xor, lor->l, lor->r);
                    }
                }
            }
            // MBA: (X ^ Y) - 2*(~X & Y) -> X - Y
            if (const minsn_t* lxor = as_sub(ins->l, m_xor)) {
                if (const minsn_t* shl = as_sub(ins->r, m_shl); shl && shl->r.is_one()) {
                    const mop_t* nx = nullptr;
                    const mop_t* y = nullptr;
                    if (match_not_x_and_y(shl->l, nx, y) &&
                        unordered_pair_match(lxor->l, lxor->r, *nx, *y)) {
                        return replace_binary(m_sub, *nx, *y);
                    }
                }
                if (const minsn_t* mul = as_sub(ins->r, m_mul)) {
                    const mop_t* scaled = mul->r.is_equal_to(2, false) ? &mul->l
                                        : (mul->l.is_equal_to(2, false) ? &mul->r : nullptr);
                    const mop_t* nx = nullptr;
                    const mop_t* y = nullptr;
                    if (scaled && match_not_x_and_y(*scaled, nx, y) &&
                        unordered_pair_match(lxor->l, lxor->r, *nx, *y)) {
                        return replace_binary(m_sub, *nx, *y);
                    }
                }
            }
            break;

        case m_add:
            if (ins->r.is_zero()) return replace_with_mov_mop(ins->l);
            if (ins->l.is_zero()) return replace_with_mov_mop(ins->r);
            // MBA: (X ^ Y) + 2*(X & Y) -> X + Y (and swapped)
            for (int side = 0; side < 2; ++side) {
                const mop_t& a = (side == 0) ? ins->l : ins->r;
                const mop_t& b = (side == 0) ? ins->r : ins->l;
                if (const minsn_t* xori = as_sub(a, m_xor)) {
                    if (const minsn_t* andi = match_twice_and(b)) {
                        if (unordered_pair_match(xori->l, xori->r, andi->l, andi->r)) {
                            return replace_binary(m_add, xori->l, xori->r);
                        }
                    }
                }
                // MBA: (X | Y) + (X & Y) -> X + Y
                if (const minsn_t* ori = as_sub(a, m_or)) {
                    if (const minsn_t* andi = as_sub(b, m_and)) {
                        if (unordered_pair_match(ori->l, ori->r, andi->l, andi->r)) {
                            return replace_binary(m_add, ori->l, ori->r);
                        }
                    }
                }
            }
            break;

        case m_and:
            if (same_pure_mop(ins->l, ins->r)) return replace_with_mov_mop(ins->l);
            if (ins->r.is_zero() || ins->l.is_zero()) return replace_with_const(0, width);
            if (is_all_ones_const(ins->r)) return replace_with_mov_mop(ins->l);
            if (is_all_ones_const(ins->l)) return replace_with_mov_mop(ins->r);
            // (X & ~X) -> 0
            if (const minsn_t* nb = as_sub(ins->r, m_bnot); nb && same_pure_mop(ins->l, nb->l)) {
                return replace_with_const(0, width);
            }
            if (const minsn_t* nb = as_sub(ins->l, m_bnot); nb && same_pure_mop(ins->r, nb->l)) {
                return replace_with_const(0, width);
            }
            // MBA XOR: (X | Y) & ~(X & Y) -> X ^ Y
            for (int side = 0; side < 2; ++side) {
                const mop_t& a = (side == 0) ? ins->l : ins->r;
                const mop_t& b = (side == 0) ? ins->r : ins->l;
                if (const minsn_t* ori = as_sub(a, m_or)) {
                    if (const minsn_t* not_and = as_sub(b, m_bnot)) {
                        if (const minsn_t* inner_and = as_sub(not_and->l, m_and)) {
                            if (unordered_pair_match(ori->l, ori->r, inner_and->l, inner_and->r)) {
                                return replace_binary(m_xor, ori->l, ori->r);
                            }
                        }
                    }
                }
            }
            break;

        case m_or:
            if (same_pure_mop(ins->l, ins->r)) return replace_with_mov_mop(ins->l);
            if (ins->r.is_zero()) return replace_with_mov_mop(ins->l);
            if (ins->l.is_zero()) return replace_with_mov_mop(ins->r);
            if (is_all_ones_const(ins->r) || is_all_ones_const(ins->l)) {
                return replace_with_const(~0ULL, width);
            }
            // (X | ~X) -> -1
            if (const minsn_t* nb = as_sub(ins->r, m_bnot); nb && same_pure_mop(ins->l, nb->l)) {
                return replace_with_const(~0ULL, width);
            }
            if (const minsn_t* nb = as_sub(ins->l, m_bnot); nb && same_pure_mop(ins->r, nb->l)) {
                return replace_with_const(~0ULL, width);
            }
            // MBA OR: (X ^ Y) | (X & Y) -> X | Y
            for (int side = 0; side < 2; ++side) {
                const mop_t& a = (side == 0) ? ins->l : ins->r;
                const mop_t& b = (side == 0) ? ins->r : ins->l;
                if (const minsn_t* xori = as_sub(a, m_xor)) {
                    if (const minsn_t* andi = as_sub(b, m_and)) {
                        if (unordered_pair_match(xori->l, xori->r, andi->l, andi->r)) {
                            return replace_binary(m_or, xori->l, xori->r);
                        }
                    }
                }
            }
            // MBA XOR: (X & ~Y) | (~X & Y) -> X ^ Y
            {
                const mop_t* nx1 = nullptr;
                const mop_t* y1 = nullptr;
                const mop_t* nx2 = nullptr;
                const mop_t* y2 = nullptr;
                if (match_not_x_and_y(ins->l, nx1, y1) &&
                    match_not_x_and_y(ins->r, nx2, y2) &&
                    same_pure_mop(*nx1, *y2) && same_pure_mop(*y1, *nx2)) {
                    return replace_binary(m_xor, *nx1, *y1);
                }
            }
            break;

        default:
            break;
    }

    return false;
}

class InsnDeobfHandler final : public optinsn_t {
public:
    std::atomic<bool>* enabled{nullptr};
    std::atomic<std::uint64_t>* rewrites{nullptr};

    int idaapi func(mblock_t* blk, minsn_t* ins, int /*optflags*/) override {
        if (!ins || !enabled || !enabled->load(std::memory_order_relaxed)) {
            return 0;
        }

        struct Visitor final : public minsn_visitor_t {
            int changes{0};
            int idaapi visit_minsn() override {
                if (simplify_single_minsn(curins)) {
                    ++changes;
                }
                return 0;
            }
        } vis;

        // Bottom-up fixed-point (bounded to 4 passes) across top-level + nested sub-insns.
        int total_changes = 0;
        for (int pass = 0; pass < 4; ++pass) {
            vis.changes = 0;
            ins->for_all_insns(vis);
            if (vis.changes == 0) break;
            total_changes += vis.changes;
        }

        if (total_changes > 0) {
            rewrites->fetch_add(static_cast<std::uint64_t>(total_changes), std::memory_order_relaxed);
            // Eliminate trivial self-assignment if top-level simplified to `mov x, x`.
            if (blk && ins->opcode == m_mov && !ins->d.empty() && same_pure_mop(ins->l, ins->d)) {
                blk->make_nop(ins);
            } else if (blk) {
                blk->mark_lists_dirty();
            }
        }
        return total_changes;
    }
};

class BlockDeobfHandler final : public optblock_t {
public:
    std::atomic<bool>* enabled{nullptr};
    std::atomic<std::uint64_t>* rewrites{nullptr};

    int idaapi func(mblock_t* blk) override {
        if (!blk || !blk->mba || !enabled || !enabled->load(std::memory_order_relaxed)) {
            return 0;
        }

        int changes = 0;

        // 1. Fold tautological/impossible self-compare conditional jumps (`jz X, X` / `jnz X, X`, etc.)
        if (blk->tail && is_mcode_jcond(blk->tail->opcode) &&
            blk->tail->opcode != m_jcnd &&
            same_pure_mop(blk->tail->l, blk->tail->r) &&
            !blk->tail->contains_call(true)) {
            const int w = blk->tail->l.size;
            blk->tail->l.make_number(0, w, blk->tail->ea);
            blk->tail->r.make_number(0, w, blk->tail->ea);
            blk->mark_lists_dirty();
            changes += std::max(1, blk->optimize_useless_jump());
        }

        // 2. Eliminate pure self-moves and fold intrablock mutated (`demut`) op pairs,
        //    including pairs separated by independent/dead flag ops (up to 8 instructions apart).
        auto is_pure_reg_or_lvar = [](const mop_t& op) noexcept {
            return (op.t == mop_r || op.t == mop_l) && op.size > 0 && op.size <= 8;
        };
        auto mops_overlap_target = [](const mop_t& op, const mop_t& target) -> bool {
            if (op.t == mop_z) return false;
            if (op.t == mop_r && target.t == mop_r) {
                const int a0 = op.r, a1 = op.r + std::max(1, op.size);
                const int b0 = target.r, b1 = target.r + std::max(1, target.size);
                return (a0 < b1) && (b0 < a1);
            }
            if (op.t == mop_l && target.t == mop_l && op.l && target.l) {
                return op.l->idx == target.l->idx;
            }
            return op.equal_mops(target, 0);
        };
        std::function<bool(const mop_t&, const mop_t&)> mop_touches_target;
        mop_touches_target = [&](const mop_t& op, const mop_t& target) -> bool {
            if (mops_overlap_target(op, target)) return true;
            if (op.t == mop_d && op.d != nullptr) {
                return mop_touches_target(op.d->l, target) ||
                       mop_touches_target(op.d->r, target) ||
                       mop_touches_target(op.d->d, target);
            }
            if (op.t == mop_p && op.pair != nullptr) {
                return mop_touches_target(op.pair->lop, target) ||
                       mop_touches_target(op.pair->hop, target);
            }
            if (op.t == mop_a && op.a != nullptr) {
                return mop_touches_target(*op.a, target);
            }
            return false;
        };
        auto insn_is_barrier = [](const minsn_t* p) -> bool {
            if (!p) return true;
            if (p->is_persistent() || p->is_assert()) return true;
            if (p->has_side_effects(true) || p->contains_call(true)) return true;
            if (is_mcode_call(p->opcode) || is_mcode_jcond(p->opcode)) return true;
            if (p->opcode == m_goto || p->opcode == m_ijmp || p->opcode == m_ret ||
                p->opcode == m_stx || p->opcode == m_ldx || p->opcode == m_ext) {
                return true;
            }
            return false;
        };
        auto find_pair_partner = [&](minsn_t* ins, const mop_t& target) -> minsn_t* {
            int scanned = 0;
            for (minsn_t* p = ins ? ins->next : nullptr; p != nullptr && scanned < 8; p = p->next) {
                if (p->opcode == m_nop) continue;
                if (p->opcode == ins->opcode && !p->is_persistent() && !p->is_assert() &&
                    !p->has_side_effects(true) &&
                    p->l.equal_mops(target, 0) && p->d.equal_mops(target, 0)) {
                    return p;
                }
                if (insn_is_barrier(p)) return nullptr;
                if (mop_touches_target(p->l, target) ||
                    mop_touches_target(p->r, target) ||
                    mop_touches_target(p->d, target)) {
                    return nullptr;
                }
                ++scanned;
            }
            return nullptr;
        };

        for (minsn_t* ins = blk->head; ins != nullptr; ins = ins->next) {
            if (ins->opcode == m_nop || ins->is_persistent() || ins->is_assert()) continue;

            if (ins->opcode == m_mov && !ins->d.empty() && same_pure_mop(ins->l, ins->d)) {
                blk->make_nop(ins);
                ++changes;
                continue;
            }

            if (ins->has_side_effects(true) || !is_pure_reg_or_lvar(ins->d) ||
                !ins->l.equal_mops(ins->d, 0)) {
                continue;
            }

            // In-place involutions on pure scalar reg/lvar (adjacent or separated by independent ops)
            if (ins->opcode == m_bnot || ins->opcode == m_neg) {
                minsn_t* nxt = find_pair_partner(ins, ins->d);
                if (nxt) {
                    blk->make_nop(ins);
                    blk->make_nop(nxt);
                    changes += 2;
                    continue;
                }
            }

            // In-place constant `add`/`xor` (adjacent or separated by independent ops)
            if (ins->opcode == m_add || ins->opcode == m_xor) {
                uint64 c1 = 0;
                if (ins->r.is_constant(&c1, false)) {
                    minsn_t* nxt = find_pair_partner(ins, ins->d);
                    uint64 c2 = 0;
                    if (nxt && nxt->r.is_constant(&c2, false)) {
                        const std::uint64_t mask = width_mask(ins->d.size);
                        const std::uint64_t combined =
                            (ins->opcode == m_add) ? ((c1 + c2) & mask) : ((c1 ^ c2) & mask);
                        if (combined == 0) {
                            blk->make_nop(ins);
                            blk->make_nop(nxt);
                            changes += 2;
                        } else {
                            ins->r.make_number(combined, ins->d.size, ins->ea);
                            blk->make_nop(nxt);
                            blk->mark_lists_dirty();
                            ++changes;
                        }
                    }
                }
            }
        }

        if (changes > 0) {
            rewrites->fetch_add(static_cast<std::uint64_t>(changes), std::memory_order_relaxed);
        }
        return changes;
    }
};

} // namespace

struct MicrocodeDeobfManager::Impl {
    InsnDeobfHandler  insn_opt;
    BlockDeobfHandler block_opt;
};

MicrocodeDeobfManager::~MicrocodeDeobfManager() {
    uninstall();
    delete impl_;
    impl_ = nullptr;
}

bool MicrocodeDeobfManager::install(bool enabled) noexcept {
    enabled_.store(enabled, std::memory_order_relaxed);
    if (installed_) {
        return true;
    }
    if (!ensure_hr_for_microcode()) {
        return false;
    }
    if (!impl_) {
        impl_ = new Impl();
        impl_->insn_opt.enabled   = &enabled_;
        impl_->insn_opt.rewrites  = &insn_rewrites_;
        impl_->block_opt.enabled  = &enabled_;
        impl_->block_opt.rewrites = &block_rewrites_;
    }
    install_optinsn_handler(&impl_->insn_opt);
    install_optblock_handler(&impl_->block_opt);
    installed_ = true;
    return true;
}

void MicrocodeDeobfManager::set_enabled(bool enabled) noexcept {
    enabled_.store(enabled, std::memory_order_relaxed);
}

void MicrocodeDeobfManager::uninstall() noexcept {
    if (!installed_ || !impl_) {
        installed_ = false;
        return;
    }
    enabled_.store(false, std::memory_order_relaxed);
    if (get_hexdsp() != nullptr) {
        remove_optblock_handler(&impl_->block_opt);
        remove_optinsn_handler(&impl_->insn_opt);
    }
    installed_ = false;
}

} // namespace smartdiff::ida_glue
