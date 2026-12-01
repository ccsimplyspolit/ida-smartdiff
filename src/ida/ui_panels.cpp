#include <smartdiff/ida/ui_panels.hpp>

#include <smartdiff/core/llm_advisor.hpp>
#include <smartdiff/core/search_engine.hpp>
#include <smartdiff/ida/migrator.hpp>
#include <smartdiff/ida/snapshot_collector.hpp>

#include <pro.h>
#include <ida.hpp>
#include <funcs.hpp>
#include <hexrays.hpp>
#include <kernwin.hpp>
#include <lines.hpp>

#if defined(SMARTDIFF_HAS_IDAX)
#include <ida/ui.hpp>
#endif

#include <algorithm>
#include <cstdio>
#include <format>
#include <sstream>
#include <vector>

namespace smartdiff::ida_glue {

namespace {

// Non-modal Chooser for borderline matches (`0.70 .. 0.89`)
struct SmartDiffReviewChooser final : public chooser_t {
    static constexpr uint32 kFlags = CH_MULTI | CH_CAN_REFRESH | CH_CAN_EDIT | CH_CAN_DEL | CH_RESTORE;
    static constexpr int kWidths[] = {8, 12, 28, 12, 12, 8, 8, 30};
    static constexpr const char* const kHeaders[] = {
        "Score", "Stage", "Donor Name", "Old RVA", "New EA", "dSize", "dBB", "Structural Delta"
    };

    UpdateSessionState* state{nullptr};

    explicit SmartDiffReviewChooser(UpdateSessionState* st)
        : chooser_t(kFlags, qnumber(kWidths), kWidths, kHeaders, "SmartDiff Review (Borderline Matches)"),
          state(st) {}

    size_t idaapi get_count() const override {
        return state ? state->last_diff_report.needs_review.size() : 0;
    }

    void idaapi get_row(qstrvec_t* cols, int* icon, chooser_item_attrs_t* attrs, size_t n) const override {
        if (!state || n >= state->last_diff_report.needs_review.size()) return;
        const auto& m = state->last_diff_report.needs_review[n];
        const ea_t new_ea = get_imagebase() + static_cast<ea_t>(m.new_rva);

        (*cols)[0].sprnt("%.1f%%", m.score * 100.0);
        (*cols)[1] = std::string(stage_name(m.stage)).c_str();
        (*cols)[2] = m.old_name.c_str();
        (*cols)[3].sprnt("0x%llX", static_cast<unsigned long long>(m.old_rva));
        (*cols)[4].sprnt("0x%llX", static_cast<unsigned long long>(new_ea));
        (*cols)[5].sprnt("%+lld", static_cast<long long>(m.delta_size));
        (*cols)[6].sprnt("%+lld", static_cast<long long>(m.delta_bbs));
        (*cols)[7] = m.structural_delta.c_str();

        if (icon) *icon = 41;
        if (attrs && m.score >= 0.85) {
            attrs->color = 0xE6FFE6; // soft green tint for high-confidence review items
        }
    }

    cbret_t idaapi enter(size_t n) override {
        if (!state || n >= state->last_diff_report.needs_review.size()) return cbret_t();
        const auto& m = state->last_diff_report.needs_review[n];
        jumpto(get_imagebase() + static_cast<ea_t>(m.new_rva));
        UiPanels::show_match_comparison_viewer(*state, m);
        return cbret_t();
    }

    // Edit (Insert/Ctrl+E) = Accept & Apply selected match(es)!
    cbret_t idaapi edit(size_t n) override {
        if (!state || n >= state->last_diff_report.needs_review.size()) return cbret_t();
        const FunctionMatch chosen = state->last_diff_report.needs_review[n];
        const auto sum = Migrator::apply_matches(
            state->donor_snapshot, state->active_snapshot,
            std::span<const FunctionMatch>(&chosen, 1),
            state->config, "SmartDiff: Accept Review Match");
        msg("[SmartDiff] Accepted '%s' -> 0x%llX (names=%zu, protos=%zu, lvars=%zu)\n",
            chosen.old_name.c_str(),
            static_cast<unsigned long long>(get_imagebase() + chosen.new_rva),
            sum.names_applied, sum.prototypes_applied, sum.lvars_applied);
        state->last_diff_report.needs_review.erase(
            state->last_diff_report.needs_review.begin() + static_cast<std::ptrdiff_t>(n));
        return cbret_t(0, chooser_base_t::ALL_CHANGED);
    }

    // Delete = Dismiss false-positive candidate from review queue
    cbret_t idaapi del(size_t n) override {
        if (!state || n >= state->last_diff_report.needs_review.size()) return cbret_t();
        state->last_diff_report.needs_review.erase(
            state->last_diff_report.needs_review.begin() + static_cast<std::ptrdiff_t>(n));
        return cbret_t(0, chooser_base_t::ALL_CHANGED);
    }
};

// Non-modal Chooser for Instant Hybrid Search Results
struct SmartDiffSearchChooser final : public chooser_t {
    static constexpr uint32 kFlags = CH_CAN_REFRESH | CH_CAN_EDIT;
    static constexpr int kWidths[] = {12, 8, 14, 30, 52};
    static constexpr const char* const kHeaders[] = {
        "Kind", "Score", "Address", "Symbol / Schema", "Details / PTN / Offsets"
    };

    std::vector<SearchHit> hits;
    std::string title_buf;

    SmartDiffSearchChooser(std::string query_str, std::vector<SearchHit> results)
        : chooser_t(kFlags, qnumber(kWidths), kWidths, kHeaders, "SmartDiff Search Results"),
          hits(std::move(results)),
          title_buf("SmartDiff Search: " + query_str) {
        title = title_buf.c_str();
    }

    size_t idaapi get_count() const override { return hits.size(); }

    void idaapi get_row(qstrvec_t* cols, int*, chooser_item_attrs_t*, size_t n) const override {
        if (n >= hits.size()) return;
        const auto& h = hits[n];
        const char* kind_s = "Semantic";
        switch (h.kind) {
            case SearchHitKind::SemanticFunction: kind_s = "Semantic"; break;
            case SearchHitKind::SimilarFunction:  kind_s = "SimilarFn"; break;
            case SearchHitKind::FieldOffsetFunc:  kind_s = "FieldXref"; break;
            case SearchHitKind::SchemaClassHit:   kind_s = "Schema/RTTI"; break;
            case SearchHitKind::SchemaFieldHit:   kind_s = "SchemaField"; break;
        }
        const ea_t ea = h.rva > 0 ? (get_imagebase() + static_cast<ea_t>(h.rva)) : BADADDR;
        (*cols)[0] = kind_s;
        (*cols)[1].sprnt("%.0f%%", h.score * 100.0);
        if (ea != BADADDR) (*cols)[2].sprnt("0x%llX", static_cast<unsigned long long>(ea));
        else (*cols)[2] = "-";
        (*cols)[3] = h.title.c_str();
        (*cols)[4] = h.subtitle.c_str();
    }

    cbret_t idaapi enter(size_t n) override {
        if (n >= hits.size()) return cbret_t();
        const auto& h = hits[n];
        if (h.rva > 0) {
            jumpto(get_imagebase() + static_cast<ea_t>(h.rva));
        }
        if (!h.c_decl.empty()) {
            if (ask_yn(ASKBTN_YES,
                       "Import '%s' struct layout directly into IDA Local Types?\n\n%s",
                       h.title.c_str(), h.c_decl.c_str()) == ASKBTN_YES) {
                if (til_t* idati = get_idati()) {
                    parse_decls(idati, h.c_decl.c_str(), nullptr, HTI_DCL | HTI_PAKDEF);
                    refresh_idaview_anyway();
                }
            }
        }
        return cbret_t();
    }
};

} // namespace

bool UiPanels::show_settings_dialog(SmartDiffConfig* config) {
    if (!config) return false;

    sval_t auto_pct   = static_cast<sval_t>(config->auto_apply_threshold * 100.0 + 0.5);
    sval_t review_pct = static_cast<sval_t>(config->review_threshold * 100.0 + 0.5);
    ushort flags_wf = 0;
    if (config->intercept_dll_updates)      flags_wf |= (1U << 0);
    if (config->auto_update_without_prompt) flags_wf |= (1U << 1);
    if (config->backup_old_idb)             flags_wf |= (1U << 2);
    if (config->auto_build_sdiff_on_open)   flags_wf |= (1U << 3);
    if (config->enable_microcode_deobf)     flags_wf |= (1U << 4);
    if (config->match_obfuscated_rtti_structurally) flags_wf |= (1U << 5);

    ushort flags_mig = 0;
    if (config->migrate_types)      flags_mig |= (1U << 0);
    if (config->migrate_names)      flags_mig |= (1U << 1);
    if (config->migrate_prototypes) flags_mig |= (1U << 2);
    if (config->migrate_comments)   flags_mig |= (1U << 3);
    if (config->migrate_lvars)      flags_mig |= (1U << 4);
    if (config->migrate_globals)    flags_mig |= (1U << 5);
    if (config->llm_enabled)        flags_mig |= (1U << 6);

    qstring llm_url(config->llm_endpoint_url.c_str());
    qstring llm_model(config->llm_model.c_str());
    qstring vmplift_exe(config->vmplift_exe_path.c_str());

    static const char kForm[] =
        "SmartDiff Settings & Threshold Profile\n\n"
        "<Auto-Apply Threshold (%) :D:3:6::>\n"
        "<Review Tab Threshold (%) :D:3:6::>\n\n"
        "Workflow Automation\n"
        "<Intercept updated DLLs (Update instead of Overwrite):C>\n"
        "<Silent 1-click Auto-Update (skip confirmation dialog):C>\n"
        "<Archive old .i64 database as timestamped .bak.i64:C>\n"
        "<Build instant Semantic + Schema .sdiff index on open:C>\n"
        "<Hex-Rays Microcode Deobfuscation (MBA & self-cmp branch cleanup):C>\n"
        "<Match obfuscated/anonymous RTTI VTables structurally:C>>\n\n"
        "Metadata Migration Scope\n"
        "<Local Types (Structs / Enums / VTables):C>\n"
        "<Function Names:C>\n"
        "<Function Prototypes:C>\n"
        "<Regular & Repeatable Comments:C>\n"
        "<Hex-Rays Decompiler Local Variables (lvars):C>\n"
        "<RTTI VTables & Globals:C>\n"
        "<Enable optional on-demand LLM Diff Advisor:C>>\n\n"
        "<VMPLift Exe Path :q:512:48::>\n"
        "<LLM Endpoint URL :q:512:48::>\n"
        "<LLM Model Name   :q:128:32::>\n\n";

    if (ask_form(kForm, &auto_pct, &review_pct, &flags_wf, &flags_mig, &vmplift_exe, &llm_url, &llm_model) != 1) {
        return false;
    }

    config->auto_apply_threshold = std::clamp(static_cast<double>(auto_pct) / 100.0, 0.50, 1.00);
    config->review_threshold     = std::clamp(static_cast<double>(review_pct) / 100.0, 0.30, config->auto_apply_threshold);

    config->intercept_dll_updates      = (flags_wf & (1U << 0)) != 0;
    config->auto_update_without_prompt = (flags_wf & (1U << 1)) != 0;
    config->backup_old_idb                      = (flags_wf & (1U << 2)) != 0;
    config->auto_build_sdiff_on_open            = (flags_wf & (1U << 3)) != 0;
    config->enable_microcode_deobf              = (flags_wf & (1U << 4)) != 0;
    config->match_obfuscated_rtti_structurally  = (flags_wf & (1U << 5)) != 0;

    config->migrate_types      = (flags_mig & (1U << 0)) != 0;
    config->migrate_names      = (flags_mig & (1U << 1)) != 0;
    config->migrate_prototypes = (flags_mig & (1U << 2)) != 0;
    config->migrate_comments   = (flags_mig & (1U << 3)) != 0;
    config->migrate_lvars      = (flags_mig & (1U << 4)) != 0;
    config->migrate_globals    = (flags_mig & (1U << 5)) != 0;
    config->llm_enabled        = (flags_mig & (1U << 6)) != 0;

    config->vmplift_exe_path = vmplift_exe.c_str();
    config->llm_endpoint_url = llm_url.c_str();
    config->llm_model        = llm_model.c_str();
    (void)config->save();
    return true;
}

bool UiPanels::ask_update_confirmation(
    std::string_view binary_path,
    const PeHeaderDigest& old_digest,
    const PeHeaderDigest& new_digest,
    SmartDiffConfig* config) {
    if (config && config->auto_update_without_prompt) {
        return true;
    }
    const double auto_pct = config ? config->auto_apply_threshold * 100.0 : 90.0;
    const double rev_pct  = config ? config->review_threshold * 100.0 : 70.0;

    const int ans = ask_yn(
        ASKBTN_YES,
        "BUTTON YES ~U~pdate & Migrate\n"
        "BUTTON NO ~K~eep Old IDB\n"
        "BUTTON CANCEL ~S~ettings...\n"
        "SmartDiff detected an updated binary for:\n%s\n\n"
        "Old MD5: %s (PE Timestamp: 0x%08X)\n"
        "New MD5: %s (PE Timestamp: 0x%08X)\n\n"
        "Update instead of overwriting?\n"
        " - Archives old .i64 -> .bak.i64\n"
        " - Creates clean .i64 for the new build\n"
        " - Auto-migrates types, names, prototypes, comments & lvars >= %.0f%%\n"
        " - Opens Review tab for %.0f%% - %.0f%% matches",
        std::string(binary_path).c_str(),
        old_digest.md5_hex.empty() ? "<unknown>" : old_digest.md5_hex.c_str(),
        old_digest.pe_timestamp,
        new_digest.md5_hex.c_str(),
        new_digest.pe_timestamp,
        auto_pct, rev_pct, auto_pct);

    if (ans == ASKBTN_CANCEL && config != nullptr) {
        if (show_settings_dialog(config)) {
            return true;
        }
        return false;
    }
    return ans == ASKBTN_YES;
}

void UiPanels::show_review_chooser(UpdateSessionState* state) {
    if (!state) return;
    auto* ch = new SmartDiffReviewChooser(state);
    ch->choose();
}

void UiPanels::show_match_comparison_viewer(
    const UpdateSessionState& state,
    const FunctionMatch& match) {
    const FunctionRecord* ofn = state.donor_snapshot.find_by_id(match.old_func_id);
    const FunctionRecord* nfn = state.active_snapshot.find_by_id(match.new_func_id);
    if (!ofn || !nfn) return;

    strvec_t lines;
    auto add_line = [&](const std::string& s) {
        lines.push_back(simpleline_t(s.c_str()));
    };

    add_line(std::format("=== SmartDiff Comparison: {} (Score: {:.1f}%, Stage: {}) ===",
                         ofn->name, match.score * 100.0, stage_name(match.stage)));
    add_line(std::format("Reason: {} | Delta: {}", match.reason, match.structural_delta));
    add_line("Tip: In 'SmartDiff Review' table, press Insert/Ctrl+E to ACCEPT match, Delete to REJECT.");
    add_line("--------------------------------------------------------------------------------");
    add_line(std::format("[OLD] {} @ RVA 0x{:X} (size={}B, BB={})",
                         ofn->name, ofn->rva, ofn->size_bytes, ofn->bb_count));
    add_line("  PTN:   " + ofn->ptn_summary);
    if (!ofn->prototype_decl.empty()) add_line("  Proto: " + ofn->prototype_decl);
    add_line("--------------------------------------------------------------------------------");
    add_line(std::format("[NEW] {} @ EA 0x{:X} (size={}B, BB={})",
                         nfn->name, get_imagebase() + nfn->rva, nfn->size_bytes, nfn->bb_count));
    add_line("  PTN:   " + nfn->ptn_summary);

    // Decompile live new function if Hex-Rays is present
    if (func_t* pfn = get_func(get_imagebase() + static_cast<ea_t>(nfn->rva))) {
        hexrays_failure_t hf;
        if (cfuncptr_t cf = decompile(pfn, &hf, DECOMP_NO_WAIT)) {
            add_line("");
            add_line("--- Live Decompiled Pseudocode (NEW) ---");
            const strvec_t& sv = cf->get_pseudocode();
            for (size_t i = 0; i < sv.size(); ++i) {
                lines.push_back(sv[i]);
            }
        }
    }

    if (state.config.llm_enabled) {
        add_line("");
        add_line("--- Querying Configured LLM Diff Advisor ---");
        const auto verdict = LlmAdvisor::query_endpoint(state.config, *ofn, *nfn, match);
        if (verdict.ok) {
            add_line("LLM Verdict: " + verdict.summary);
        } else {
            add_line("LLM Notice: " + verdict.error_message);
        }
    }

    std::vector<std::string> plain_lines;
    plain_lines.reserve(lines.size());
    for (size_t i = 0; i < lines.size(); ++i) {
        qstring clean;
        tag_remove(&clean, lines[i].line);
        plain_lines.emplace_back(clean.c_str());
    }

#if defined(SMARTDIFF_HAS_IDAX)
    if (auto viewer = ida::ui::create_custom_viewer("SmartDiff Match Inspector", plain_lines)) {
        (void)ida::ui::show_widget(*viewer, {.position = ida::ui::DockPosition::Tab});
        return;
    }
#endif
    for (const auto& l : plain_lines) {
        msg("%s\n", l.c_str());
    }
}

void UiPanels::show_hybrid_search_dialog(UpdateSessionState* state) {
    if (!state) return;
    state->ensure_active_index(false);

    static qstring s_last_query("offset:+0x10");
    static const char kSearchForm[] =
        "SmartDiff Instant Hybrid Search (Semantic + Schema + Offsets)\n\n"
        "Examples:\n"
        "  crc32 checksum       (Semantic / Idiom / Pseudocode FTS5)\n"
        "  offset:+0x148        (All functions & Schema fields at +0x148)\n"
        "  vcall:+0x28          (All indirect virtual calls at +0x28)\n"
        "  layout:+0x18,+0x40   (Functions matching struct offset profile)\n"
        "  schema:Entity        (Engine Schema / RTTI classes + 1-click Local Type import)\n"
        "  field:m_iHealth      (Schema field lookup)\n\n"
        "<Query:q:512:56::>\n\n";

    if (ask_form(kSearchForm, &s_last_query) != 1 || s_last_query.empty()) {
        return;
    }

    auto hits = SearchEngine::query(state->active_store, s_last_query.c_str(), 200);
    if (hits.empty()) {
        info("SmartDiff Search: No matches found for '%s'.", s_last_query.c_str());
        return;
    }

    auto* ch = new SmartDiffSearchChooser(s_last_query.c_str(), std::move(hits));
    ch->choose();
}

void UiPanels::show_similar_functions_for_current_ea(UpdateSessionState* state) {
    if (!state) return;
    state->ensure_active_index(false);

    const ea_t screen_ea = get_screen_ea();
    func_t* pfn = get_func(screen_ea);
    if (!pfn) {
        warning("SmartDiff: Place cursor inside a function first.");
        return;
    }
    const std::uint64_t rva = static_cast<std::uint64_t>(pfn->start_ea - get_imagebase());
    const FunctionRecord* target = state->active_snapshot.find_by_rva(rva);
    if (!target) {
        state->ensure_active_index(true);
        target = state->active_snapshot.find_by_rva(rva);
        if (!target) return;
    }

    auto hits = SearchEngine::find_similar_functions(state->active_snapshot, target->id, 40);
    if (hits.empty()) {
        info("SmartDiff: No structurally/semantically similar functions (>=35%%) found for %s.",
             target->name.c_str());
        return;
    }
    auto* ch = new SmartDiffSearchChooser("Similar to " + target->name, std::move(hits));
    ch->choose();
}

} // namespace smartdiff::ida_glue
