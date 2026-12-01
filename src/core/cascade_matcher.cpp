#include <smartdiff/core/cascade_matcher.hpp>
#include <smartdiff/core/fingerprint.hpp>
#include <smartdiff/core/ptn_signature.hpp>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <format>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace smartdiff {

namespace {

struct ArrayHash128 {
    std::size_t operator()(const std::array<std::uint64_t, 2>& a) const noexcept {
        return static_cast<std::size_t>(a[0] ^ (a[1] * 0x9E3779B97F4A7C15ULL));
    }
};

struct PairHash64 {
    std::size_t operator()(const std::pair<std::uint64_t, std::uint64_t>& p) const noexcept {
        return static_cast<std::size_t>(p.first ^ (p.second * 0xC2B2AE3D27D4EB4FULL));
    }
};

double cfg_scalar_similarity(const FunctionRecord& a, const FunctionRecord& b) noexcept {
    if (a.bb_count == 0 && b.bb_count == 0) return 1.0;
    const double max_bb = static_cast<double>(std::max(a.bb_count, b.bb_count));
    const double bb_sim = max_bb > 0.0
        ? 1.0 - (static_cast<double>(std::abs(static_cast<int>(a.bb_count) - static_cast<int>(b.bb_count))) / max_bb)
        : 1.0;
    const double max_sz = static_cast<double>(std::max(a.size_bytes, b.size_bytes));
    const double sz_sim = max_sz > 0.0
        ? 1.0 - (static_cast<double>(std::abs(static_cast<int>(a.size_bytes) - static_cast<int>(b.size_bytes))) / max_sz)
        : 1.0;
    const double md_max = std::max({a.md_index, b.md_index, 1.0});
    const double md_sim = 1.0 - std::min(1.0, std::abs(a.md_index - b.md_index) / md_max);
    return 0.40 * bb_sim + 0.30 * sz_sim + 0.30 * md_sim;
}

} // namespace

CascadeMatcher::CascadeMatcher(SmartDiffConfig config)
    : config_(std::move(config)) {}

double CascadeMatcher::compute_composite_similarity(
    const FunctionRecord& a,
    const FunctionRecord& b) {
    const double s_sdr  = sdr_jaccard_similarity(a.sdr_bits, b.sdr_bits);
    const double s_offs = field_layout_similarity(a.field_accesses, b.field_accesses);
    const double s_cc   = constants_and_calls_similarity(a, b);
    const double s_cfg  = cfg_scalar_similarity(a, b);
    return std::clamp(0.35 * s_sdr + 0.30 * s_offs + 0.20 * s_cc + 0.15 * s_cfg, 0.0, 1.0);
}

DiffReport CascadeMatcher::run(
    const BinarySnapshot& old_snap,
    const BinarySnapshot& new_snap,
    const MatchProgressCallback& on_progress) const {
    const auto t_start = std::chrono::steady_clock::now();
    DiffReport report{};

    const std::size_t n_old = old_snap.functions.size();
    const std::size_t n_new = new_snap.functions.size();
    if (n_old == 0 || n_new == 0) {
        for (const auto& f : old_snap.functions) report.unmatched_old_ids.push_back(f.id);
        for (const auto& f : new_snap.functions) report.unmatched_new_ids.push_back(f.id);
        return report;
    }

    std::unordered_map<std::uint32_t, std::size_t> old_idx_by_id, new_idx_by_id;
    old_idx_by_id.reserve(n_old);
    new_idx_by_id.reserve(n_new);
    for (std::size_t i = 0; i < n_old; ++i) old_idx_by_id[old_snap.functions[i].id] = i;
    for (std::size_t j = 0; j < n_new; ++j) new_idx_by_id[new_snap.functions[j].id] = j;

    std::vector<std::int64_t> old_to_new(n_old, -1);
    std::vector<std::int64_t> new_to_old(n_new, -1);
    std::vector<FunctionMatch> accepted;
    accepted.reserve(std::min(n_old, n_new));

    auto commit_match = [&](std::size_t oi, std::size_t nj, double score, double second_best,
                            MatchStage stage, std::string reason) {
        if (old_to_new[oi] != -1 || new_to_old[nj] != -1) return;
        old_to_new[oi] = static_cast<std::int64_t>(nj);
        new_to_old[nj] = static_cast<std::int64_t>(oi);
        ++report.stage_counts[static_cast<std::size_t>(stage)];

        const auto& ofn = old_snap.functions[oi];
        const auto& nfn = new_snap.functions[nj];
        FunctionMatch m{};
        m.old_func_id      = ofn.id;
        m.new_func_id      = nfn.id;
        m.old_rva          = ofn.rva;
        m.new_rva          = nfn.rva;
        m.score            = score;
        m.second_best_score = second_best;
        m.margin           = std::max(0.0, score - second_best);
        m.stage            = stage;
        m.delta_size       = static_cast<std::int64_t>(nfn.size_bytes) - static_cast<std::int64_t>(ofn.size_bytes);
        m.delta_bbs        = static_cast<std::int64_t>(nfn.bb_count) - static_cast<std::int64_t>(ofn.bb_count);
        m.old_name         = ofn.name;
        m.new_current_name = nfn.name;
        m.reason           = std::move(reason);
        m.structural_delta = explain_structural_delta(ofn, nfn);
        accepted.push_back(std::move(m));
    };

    // ── Stage 0: Domain Anchors (Exports, RTTI VTable slots, Unique Strings) ──
    {
        // 0a. Exact Exported / Mangled Public Symbol Names
        std::unordered_map<std::string_view, std::vector<std::size_t>> new_by_export;
        for (std::size_t j = 0; j < n_new; ++j) {
            const auto& nf = new_snap.functions[j];
            if (nf.is_exported && is_meaningful_function_name(nf.name)) {
                new_by_export[nf.name].push_back(j);
            }
        }
        for (std::size_t i = 0; i < n_old; ++i) {
            const auto& of = old_snap.functions[i];
            if (of.is_exported && is_meaningful_function_name(of.name)) {
                auto it = new_by_export.find(of.name);
                if (it != new_by_export.end() && it->second.size() == 1) {
                    commit_match(i, it->second[0], 1.00, 0.0, MatchStage::DomainAnchor,
                                 "Unique exported symbol");
                }
            }
        }

        // 0b. RTTI / Schema VTable Slot Anchors: (class_name, vtable_index, slot_index)
        std::unordered_map<std::string, std::vector<std::size_t>> old_vt, new_vt;
        for (std::size_t i = 0; i < n_old; ++i) {
            if (old_to_new[i] == -1 && old_snap.functions[i].vtable_anchor) {
                const auto& vt = *old_snap.functions[i].vtable_anchor;
                old_vt[std::format("{}#{}:{}", vt.class_name, vt.vtable_index, vt.slot_index)].push_back(i);
            }
        }
        for (std::size_t j = 0; j < n_new; ++j) {
            if (new_to_old[j] == -1 && new_snap.functions[j].vtable_anchor) {
                const auto& vt = *new_snap.functions[j].vtable_anchor;
                new_vt[std::format("{}#{}:{}", vt.class_name, vt.vtable_index, vt.slot_index)].push_back(j);
            }
        }
        for (const auto& [key, o_vec] : old_vt) {
            if (o_vec.size() != 1) continue;
            auto it = new_vt.find(key);
            if (it != new_vt.end() && it->second.size() == 1) {
                const std::size_t oi = o_vec[0];
                const std::size_t nj = it->second[0];
                const double body_sim = compute_composite_similarity(old_snap.functions[oi], new_snap.functions[nj]);
                const double sc = body_sim >= 0.45 ? 0.98 : 0.86;
                commit_match(oi, nj, sc, 0.0, MatchStage::DomainAnchor,
                             std::format("RTTI/Schema vtable slot {}", key));
            }
        }

        // 0c. Unique String Reference Anchor (1-to-1 string referenced by exactly one function in each binary)
        std::unordered_map<std::string_view, std::vector<std::size_t>> old_str_owners, new_str_owners;
        for (std::size_t i = 0; i < n_old; ++i) {
            if (old_to_new[i] != -1) continue;
            for (const auto& s : old_snap.functions[i].string_refs) {
                if (s.size() >= 6) old_str_owners[s].push_back(i);
            }
        }
        for (std::size_t j = 0; j < n_new; ++j) {
            if (new_to_old[j] != -1) continue;
            for (const auto& s : new_snap.functions[j].string_refs) {
                if (s.size() >= 6) new_str_owners[s].push_back(j);
            }
        }
        for (const auto& [s, o_vec] : old_str_owners) {
            if (o_vec.size() != 1) continue;
            auto it = new_str_owners.find(s);
            if (it != new_str_owners.end() && it->second.size() == 1) {
                const std::size_t oi = o_vec[0];
                const std::size_t nj = it->second[0];
                if (old_to_new[oi] == -1 && new_to_old[nj] == -1) {
                    const double sim = compute_composite_similarity(old_snap.functions[oi], new_snap.functions[nj]);
                    commit_match(oi, nj, std::max(0.94, sim), 0.0, MatchStage::DomainAnchor,
                                 std::format("Unique string anchor \"{}\"", s.substr(0, 32)));
                }
            }
        }

        // 0d. Anonymous / Obfuscated RTTI VTable Structural Matching
        if (config_.match_obfuscated_rtti_structurally &&
            !old_snap.schemas.empty() && !new_snap.schemas.empty()) {
            using ShapeKey = std::pair<std::uint64_t, std::uint64_t>;
            std::unordered_map<ShapeKey, std::vector<const SchemaClass*>, PairHash64> old_vtables, new_vtables;
            for (const auto& sc : old_snap.schemas) {
                if (sc.vtable_method_rvas.size() >= 2) {
                    old_vtables[{sc.vtable_method_rvas.size(), sc.base_classes.size()}].push_back(&sc);
                }
            }
            for (const auto& sc : new_snap.schemas) {
                if (sc.vtable_method_rvas.size() >= 2) {
                    new_vtables[{sc.vtable_method_rvas.size(), sc.base_classes.size()}].push_back(&sc);
                }
            }

            std::unordered_set<const SchemaClass*> used_new_vtables;
            for (const auto& [shape, old_group] : old_vtables) {
                auto new_it = new_vtables.find(shape);
                if (new_it == new_vtables.end()) continue;
                const auto& new_group = new_it->second;

                struct VtCand {
                    const SchemaClass* old_sc;
                    const SchemaClass* new_sc;
                    double avg_sim;
                    double second_sim;
                };
                std::vector<VtCand> accepted_pairs;

                for (const SchemaClass* osc : old_group) {
                    double best_sim = 0.0;
                    double second_sim = 0.0;
                    const SchemaClass* best_nsc = nullptr;

                    for (const SchemaClass* nsc : new_group) {
                        if (used_new_vtables.contains(nsc)) continue;
                        double sum_sim = 0.0;
                        std::size_t valid_slots = 0;
                        std::size_t linked_anchors = 0;
                        for (std::size_t k = 0; k < osc->vtable_method_rvas.size(); ++k) {
                            const auto* ofn = old_snap.find_by_rva(osc->vtable_method_rvas[k]);
                            const auto* nfn = new_snap.find_by_rva(nsc->vtable_method_rvas[k]);
                            if (!ofn || !nfn) continue;
                            auto oit = old_idx_by_id.find(ofn->id);
                            auto nit = new_idx_by_id.find(nfn->id);
                            if (oit == old_idx_by_id.end() || nit == new_idx_by_id.end()) continue;

                            double slot_sim = compute_composite_similarity(*ofn, *nfn);
                            if (old_to_new[oit->second] == static_cast<std::int64_t>(nit->second)) {
                                slot_sim = std::max(slot_sim, 0.96);
                                ++linked_anchors;
                            }
                            sum_sim += slot_sim;
                            ++valid_slots;
                        }
                        if (valid_slots < 2) continue;
                        double avg = sum_sim / static_cast<double>(valid_slots);
                        if (linked_anchors > 0) avg = std::min(1.0, avg + 0.04 * static_cast<double>(linked_anchors));
                        if (avg > best_sim) {
                            second_sim = best_sim;
                            best_sim = avg;
                            best_nsc = nsc;
                        } else if (avg > second_sim) {
                            second_sim = avg;
                        }
                    }

                    if (best_nsc && best_sim >= 0.70 && (best_sim - second_sim) >= config_.min_margin) {
                        accepted_pairs.push_back({osc, best_nsc, best_sim, second_sim});
                        used_new_vtables.insert(best_nsc);
                    }
                }

                for (const auto& pair : accepted_pairs) {
                    for (std::size_t k = 0; k < pair.old_sc->vtable_method_rvas.size(); ++k) {
                        const auto* ofn = old_snap.find_by_rva(pair.old_sc->vtable_method_rvas[k]);
                        const auto* nfn = new_snap.find_by_rva(pair.new_sc->vtable_method_rvas[k]);
                        if (!ofn || !nfn) continue;
                        auto oit = old_idx_by_id.find(ofn->id);
                        auto nit = new_idx_by_id.find(nfn->id);
                        if (oit == old_idx_by_id.end() || nit == new_idx_by_id.end()) continue;
                        if (old_to_new[oit->second] == -1 && new_to_old[nit->second] == -1) {
                            const double slot_sim = compute_composite_similarity(*ofn, *nfn);
                            const double final_score = std::max(slot_sim, std::min(0.96, 0.85 * pair.avg_sim + 0.15 * slot_sim));
                            commit_match(oit->second, nit->second, final_score, pair.second_sim,
                                         MatchStage::DomainAnchor,
                                         std::format("Obfuscated RTTI vtable structure ({} slots, slot #{})",
                                                     pair.old_sc->vtable_method_rvas.size(), k));
                        }
                    }
                }
            }
        }
    }
    if (on_progress && !on_progress({MatchStage::DomainAnchor, accepted.size(), n_old})) return report;

    // ── Stage 1: Exact Relocation-Masked PIC Byte Hash ────────────────────────
    {
        std::unordered_map<std::array<std::uint64_t, 2>, std::vector<std::size_t>, ArrayHash128> old_pic, new_pic;
        for (std::size_t i = 0; i < n_old; ++i) {
            const auto& f = old_snap.functions[i];
            if (old_to_new[i] == -1 && !f.is_library_or_thunk && f.size_bytes >= 12 &&
                (f.reloc_masked_hash[0] != 0 || f.reloc_masked_hash[1] != 0)) {
                old_pic[f.reloc_masked_hash].push_back(i);
            }
        }
        for (std::size_t j = 0; j < n_new; ++j) {
            const auto& f = new_snap.functions[j];
            if (new_to_old[j] == -1 && !f.is_library_or_thunk && f.size_bytes >= 12 &&
                (f.reloc_masked_hash[0] != 0 || f.reloc_masked_hash[1] != 0)) {
                new_pic[f.reloc_masked_hash].push_back(j);
            }
        }
        for (const auto& [h, o_vec] : old_pic) {
            auto it = new_pic.find(h);
            if (it == new_pic.end()) continue;
            if (o_vec.size() == 1 && it->second.size() == 1) {
                commit_match(o_vec[0], it->second[0], 0.99, 0.0, MatchStage::ExactRelocMasked,
                             "1:1 relocation-masked byte hash");
            }
        }
    }
    if (on_progress && !on_progress({MatchStage::ExactRelocMasked, accepted.size(), n_old})) return report;

    // ── Stage 2: Structural CFG WL-2 + Instruction Shape Hash ────────────────
    {
        std::unordered_map<std::pair<std::uint64_t, std::uint64_t>, std::vector<std::size_t>, PairHash64> old_wl, new_wl;
        for (std::size_t i = 0; i < n_old; ++i) {
            const auto& f = old_snap.functions[i];
            if (old_to_new[i] == -1 && f.insn_count >= 5 && (f.cfg_wl2_hash != 0 || f.shape_hash != 0)) {
                old_wl[{f.cfg_wl2_hash, f.shape_hash}].push_back(i);
            }
        }
        for (std::size_t j = 0; j < n_new; ++j) {
            const auto& f = new_snap.functions[j];
            if (new_to_old[j] == -1 && f.insn_count >= 5 && (f.cfg_wl2_hash != 0 || f.shape_hash != 0)) {
                new_wl[{f.cfg_wl2_hash, f.shape_hash}].push_back(j);
            }
        }
        for (const auto& [key, o_vec] : old_wl) {
            if (o_vec.size() != 1) continue;
            auto it = new_wl.find(key);
            if (it != new_wl.end() && it->second.size() == 1) {
                const std::size_t oi = o_vec[0];
                const std::size_t nj = it->second[0];
                const double comp = compute_composite_similarity(old_snap.functions[oi], new_snap.functions[nj]);
                commit_match(oi, nj, std::max(0.95, comp), 0.0, MatchStage::CfgWlShape,
                             "1:1 CFG WL-2 + instruction shape");
            }
        }
    }
    if (on_progress && !on_progress({MatchStage::CfgWlShape, accepted.size(), n_old})) return report;

    // ── Stage 0e (post-Stage 2): Mutation-Normalized Core Hash Matching ──────
    // Catches VMP-mutated (`demut_sub_*`) / OLLVM functions whose raw PIC bytes
    // and split CFG changed due to dead-flag noise or register renaming.
    if (config_.match_mutated_functions_normalized) {
        std::unordered_map<std::uint64_t, std::vector<std::size_t>> old_norm, new_norm;
        for (std::size_t i = 0; i < n_old; ++i) {
            const auto& f = old_snap.functions[i];
            if (old_to_new[i] == -1 && !f.is_library_or_thunk &&
                f.insn_count >= 6 && f.normalized_body_hash != 0) {
                old_norm[f.normalized_body_hash].push_back(i);
            }
        }
        for (std::size_t j = 0; j < n_new; ++j) {
            const auto& f = new_snap.functions[j];
            if (new_to_old[j] == -1 && !f.is_library_or_thunk &&
                f.insn_count >= 6 && f.normalized_body_hash != 0) {
                new_norm[f.normalized_body_hash].push_back(j);
            }
        }
        for (const auto& [nh, o_vec] : old_norm) {
            auto it = new_norm.find(nh);
            if (it == new_norm.end()) continue;
            const auto& n_vec = it->second;
            if (o_vec.size() == 1 && n_vec.size() == 1) {
                const std::size_t oi = o_vec[0];
                const std::size_t nj = n_vec[0];
                const auto& ofn = old_snap.functions[oi];
                const auto& nfn = new_snap.functions[nj];
                const double comp = compute_composite_similarity(ofn, nfn);
                const double cc   = constants_and_calls_similarity(ofn, nfn);
                const double offs = field_layout_similarity(ofn.field_accesses, nfn.field_accesses);
                const double best_evidence = std::max({comp, cc, offs});
                const double sc = std::clamp(0.84 + 0.13 * best_evidence, 0.0, 0.97);
                if (sc >= config_.review_threshold) {
                    commit_match(oi, nj, sc, 0.0, MatchStage::CfgWlShape,
                                 "1:1 normalized mutation core (Stage 0e)");
                }
            } else if (o_vec.size() <= 8 && n_vec.size() <= 8) {
                for (std::size_t oi : o_vec) {
                    if (old_to_new[oi] != -1) continue;
                    double best_sc = 0.0, second_sc = 0.0;
                    std::size_t best_nj = 0;
                    for (std::size_t nj : n_vec) {
                        if (new_to_old[nj] != -1) continue;
                        const double comp = compute_composite_similarity(old_snap.functions[oi], new_snap.functions[nj]);
                        const double sc = std::clamp(0.72 + 0.24 * comp, 0.0, 0.96);
                        if (sc > best_sc) {
                            second_sc = best_sc;
                            best_sc = sc;
                            best_nj = nj;
                        } else if (sc > second_sc) {
                            second_sc = sc;
                        }
                    }
                    if (best_sc >= config_.review_threshold && (best_sc - second_sc) >= config_.min_margin) {
                        commit_match(oi, best_nj, best_sc, second_sc, MatchStage::CfgWlShape,
                                     "Disambiguated normalized mutation core (Stage 0e)");
                    }
                }
            }
        }
    }

    // ── Stage 3: Callgraph Neighborhood Propagation (Iterative Fixed-Point) ──
    {
        // Build reverse caller lists
        std::vector<std::vector<std::size_t>> old_callers(n_old), new_callers(n_new);
        std::vector<std::vector<std::size_t>> old_callees_idx(n_old), new_callees_idx(n_new);
        for (std::size_t i = 0; i < n_old; ++i) {
            for (const auto& ce : old_snap.functions[i].callees) {
                if (auto it = old_idx_by_id.find(ce.callee_id); it != old_idx_by_id.end()) {
                    old_callees_idx[i].push_back(it->second);
                    old_callers[it->second].push_back(i);
                }
            }
        }
        for (std::size_t j = 0; j < n_new; ++j) {
            for (const auto& ce : new_snap.functions[j].callees) {
                if (auto it = new_idx_by_id.find(ce.callee_id); it != new_idx_by_id.end()) {
                    new_callees_idx[j].push_back(it->second);
                    new_callers[it->second].push_back(j);
                }
            }
        }

        for (int epoch = 0; epoch < 4; ++epoch) {
            std::size_t matched_in_epoch = 0;

            // Propagate from matched parents -> unmatched callees by call ordinal + similarity
            for (std::size_t oi = 0; oi < n_old; ++oi) {
                const std::int64_t nj_s = old_to_new[oi];
                if (nj_s < 0) continue;
                const auto nj = static_cast<std::size_t>(nj_s);

                const auto& oc = old_callees_idx[oi];
                const auto& nc = new_callees_idx[nj];
                if (oc.empty() || nc.empty()) continue;

                // If same call count, positional correspondence is a strong prior
                if (oc.size() == nc.size()) {
                    for (std::size_t k = 0; k < oc.size(); ++k) {
                        const std::size_t u = oc[k];
                        const std::size_t v = nc[k];
                        if (old_to_new[u] != -1 || new_to_old[v] != -1) continue;
                        const double sim = compute_composite_similarity(old_snap.functions[u], new_snap.functions[v]);
                        if (sim >= config_.review_threshold) {
                            const double boosted = std::min(0.96, sim + 0.12);
                            commit_match(u, v, boosted, std::max(0.0, boosted - 0.15),
                                         MatchStage::CallgraphPropagation,
                                         std::format("Positional callee #{} of {}", k, old_snap.functions[oi].name));
                            ++matched_in_epoch;
                        }
                    }
                }
            }

            // Propagate from multiple matched neighbors voting for the same candidate
            for (std::size_t oi = 0; oi < n_old; ++oi) {
                if (old_to_new[oi] != -1 || old_snap.functions[oi].is_library_or_thunk) continue;
                std::unordered_map<std::size_t, int> votes;
                for (std::size_t p : old_callers[oi]) {
                    if (old_to_new[p] >= 0) {
                        for (std::size_t cand : new_callees_idx[static_cast<std::size_t>(old_to_new[p])]) {
                            if (new_to_old[cand] == -1) ++votes[cand];
                        }
                    }
                }
                for (std::size_t ch : old_callees_idx[oi]) {
                    if (old_to_new[ch] >= 0) {
                        for (std::size_t cand : new_callers[static_cast<std::size_t>(old_to_new[ch])]) {
                            if (new_to_old[cand] == -1) ++votes[cand];
                        }
                    }
                }
                if (votes.empty()) continue;

                std::size_t best_j = 0;
                double best_sc = 0.0, second_sc = 0.0;
                for (const auto& [cand, vcount] : votes) {
                    const double base = compute_composite_similarity(old_snap.functions[oi], new_snap.functions[cand]);
                    const double bonus = std::min(0.14, 0.05 * static_cast<double>(vcount));
                    const double sc = std::min(0.96, base + bonus);
                    if (sc > best_sc) {
                        second_sc = best_sc;
                        best_sc = sc;
                        best_j = cand;
                    } else if (sc > second_sc) {
                        second_sc = sc;
                    }
                }
                if (best_sc >= config_.auto_apply_threshold && (best_sc - second_sc) >= config_.min_margin) {
                    commit_match(oi, best_j, best_sc, second_sc, MatchStage::CallgraphPropagation,
                                 "Callgraph neighbor consensus");
                    ++matched_in_epoch;
                }
            }

            if (matched_in_epoch == 0) break;
        }
    }
    if (on_progress && !on_progress({MatchStage::CallgraphPropagation, accepted.size(), n_old})) return report;

    // ── Stage 4: Parallel Semantic + Field-Offset + 2048-bit SDR Matching ────
    {
        std::vector<std::size_t> rem_old, rem_new;
        for (std::size_t i = 0; i < n_old; ++i) {
            if (old_to_new[i] == -1 && !old_snap.functions[i].is_library_or_thunk) rem_old.push_back(i);
        }
        for (std::size_t j = 0; j < n_new; ++j) {
            if (new_to_old[j] == -1 && !new_snap.functions[j].is_library_or_thunk) rem_new.push_back(j);
        }

        if (!rem_old.empty() && !rem_new.empty()) {
            // Sort new candidates by size_bytes so each worker only scans compatible [0.35x .. 2.8x] size window
            std::ranges::sort(rem_new, [&](std::size_t a, std::size_t b) {
                return new_snap.functions[a].size_bytes < new_snap.functions[b].size_bytes;
            });
            std::vector<std::uint32_t> sorted_new_sizes(rem_new.size());
            for (std::size_t k = 0; k < rem_new.size(); ++k) {
                sorted_new_sizes[k] = new_snap.functions[rem_new[k]].size_bytes;
            }

            struct CandidatePair {
                std::size_t oi{0};
                std::size_t nj{0};
                double      score{0.0};
                double      second_best{0.0};
            };

            std::vector<std::optional<CandidatePair>> best_per_old(rem_old.size());
            const unsigned hw = std::max(1U, std::thread::hardware_concurrency());
            const std::size_t num_threads = std::min<std::size_t>(hw, rem_old.size());
            const std::size_t chunk = (rem_old.size() + num_threads - 1) / num_threads;

            {
                std::vector<std::jthread> pool;
                pool.reserve(num_threads);
                for (std::size_t t = 0; t < num_threads; ++t) {
                    const std::size_t begin = t * chunk;
                    const std::size_t end = std::min(rem_old.size(), begin + chunk);
                    if (begin >= end) break;

                    pool.emplace_back([&, begin, end]() {
                        for (std::size_t idx = begin; idx < end; ++idx) {
                            const std::size_t oi = rem_old[idx];
                            const auto& ofn = old_snap.functions[oi];
                            const std::uint32_t min_sz = ofn.size_bytes > 32 ? ofn.size_bytes / 3U : 0U;
                            const std::uint32_t max_sz = std::max<std::uint32_t>(ofn.size_bytes * 3U, 64U);

                            auto lo_it = std::ranges::lower_bound(sorted_new_sizes, min_sz);
                            auto hi_it = std::ranges::upper_bound(sorted_new_sizes, max_sz);
                            const auto k_lo = static_cast<std::size_t>(std::distance(sorted_new_sizes.begin(), lo_it));
                            const auto k_hi = static_cast<std::size_t>(std::distance(sorted_new_sizes.begin(), hi_it));

                            double best_sc = 0.0, second_sc = 0.0;
                            std::size_t best_nj = 0;
                            for (std::size_t k = k_lo; k < k_hi; ++k) {
                                const std::size_t nj = rem_new[k];
                                const double sc = compute_composite_similarity(ofn, new_snap.functions[nj]);
                                if (sc > best_sc) {
                                    second_sc = best_sc;
                                    best_sc = sc;
                                    best_nj = nj;
                                } else if (sc > second_sc) {
                                    second_sc = sc;
                                }
                            }
                            if (best_sc >= config_.review_threshold) {
                                best_per_old[idx] = CandidatePair{oi, best_nj, best_sc, second_sc};
                            }
                        }
                    });
                }
            } // std::jthread joins automatically here

            std::vector<CandidatePair> ranked;
            ranked.reserve(rem_old.size());
            for (auto& cp : best_per_old) {
                if (cp.has_value()) ranked.push_back(*cp);
            }
            std::ranges::sort(ranked, [](const CandidatePair& a, const CandidatePair& b) {
                return a.score > b.score;
            });

            for (const auto& cp : ranked) {
                commit_match(cp.oi, cp.nj, cp.score, cp.second_best,
                             MatchStage::SemanticLayoutSdr,
                             "Composite SDR + field-offset + constant match");
            }
        }
    }

    // ── Partition into Auto-Apply vs Borderline Review ───────────────────────
    for (auto& m : accepted) {
        const bool confident_stage =
            (m.stage == MatchStage::DomainAnchor && m.score >= config_.auto_apply_threshold) ||
            (m.stage == MatchStage::ExactRelocMasked);
        const bool passes_threshold =
            m.score >= config_.auto_apply_threshold &&
            (confident_stage || m.margin >= config_.min_margin);

        if (passes_threshold) {
            report.auto_apply.push_back(std::move(m));
        } else if (m.score >= config_.review_threshold) {
            report.needs_review.push_back(std::move(m));
        }
    }

    std::ranges::sort(report.auto_apply, [](const FunctionMatch& a, const FunctionMatch& b) {
        return a.score > b.score;
    });
    std::ranges::sort(report.needs_review, [](const FunctionMatch& a, const FunctionMatch& b) {
        return a.score > b.score;
    });

    for (std::size_t i = 0; i < n_old; ++i) {
        if (old_to_new[i] == -1) report.unmatched_old_ids.push_back(old_snap.functions[i].id);
    }
    for (std::size_t j = 0; j < n_new; ++j) {
        if (new_to_old[j] == -1) report.unmatched_new_ids.push_back(new_snap.functions[j].id);
    }

    const auto t_end = std::chrono::steady_clock::now();
    report.elapsed_ms = std::chrono::duration<double, std::milli>(t_end - t_start).count();
    return report;
}

} // namespace smartdiff
