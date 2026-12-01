#pragma once

#include <smartdiff/ida/update_interceptor.hpp>

namespace smartdiff::ida_glue {

class UiPanels {
public:
    // Show SmartDiff configuration & threshold settings form
    static bool show_settings_dialog(SmartDiffConfig* config);

    // Prompt user when an updated DLL is detected (returns true to proceed with archive + migrate)
    static bool ask_update_confirmation(
        std::string_view binary_path,
        const PeHeaderDigest& old_digest,
        const PeHeaderDigest& new_digest,
        SmartDiffConfig* config);

    // Open non-modal "SmartDiff Review" chooser tab for borderline matches (0.70..0.89)
    static void show_review_chooser(UpdateSessionState* state);

    // Open side-by-side pseudocode / PTN comparison viewer for a single FunctionMatch
    static void show_match_comparison_viewer(
        const UpdateSessionState& state,
        const FunctionMatch& match);

    // Open instant Hybrid Search dialog & results chooser (semantic + schema + rtti + offset:+0x...)
    static void show_hybrid_search_dialog(UpdateSessionState* state);

    // Find and display functions semantically/structurally similar to current cursor function
    static void show_similar_functions_for_current_ea(UpdateSessionState* state);
};

} // namespace smartdiff::ida_glue
