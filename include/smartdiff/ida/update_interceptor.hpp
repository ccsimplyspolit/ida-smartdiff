#pragma once

#include <smartdiff/core/config.hpp>
#include <smartdiff/core/model.hpp>
#include <smartdiff/core/sdiff_store.hpp>

#include <memory>
#include <string>
#include <string_view>

namespace smartdiff::ida_glue {

class UpdateSessionState {
public:
    SmartDiffConfig config;
    BinarySnapshot  active_snapshot;
    BinarySnapshot  donor_snapshot;
    DiffReport      last_diff_report;
    SdiffStore      active_store;
    bool            index_ready{false};
    bool            pending_migration_checked{false};

    void ensure_active_index(bool force_rebuild = false);
    void save_active_sidecar();
};

class UpdateInterceptor {
public:
    explicit UpdateInterceptor(UpdateSessionState* state);

    // Called from HT_UI::ui_preprocess_action("OpenFile") or Smart Open hotkey (Ctrl+Shift+U).
    // Returns true if SmartDiff intercepted and handled the file open workflow.
    bool handle_smart_open_dialog();
    bool prepare_binary_path_before_open(std::string_view dll_path);

    // Called on database_inited: detects if on-disk DLL changed vs open .i64 input_md5
    void on_database_inited(bool is_new_database);

    // Called on idb_event::auto_empty_finally: runs pending migration if `.sdiff.pending` exists,
    // and builds/refreshes instant hybrid search index `.sdiff`.
    void on_auto_analysis_complete();

    // Explicit diff/import against any user-selected `.i64` or `.sdiff` donor file
    void run_interactive_donor_diff(std::string_view donor_path = {});

    // Export an external unopened `.i64` to `.sdiff` via sibling `smartdiff_cli.exe`
    [[nodiscard]] static bool export_unopened_idb_via_cli(
        std::string_view old_i64_path,
        std::string_view out_sdiff_path);

    // Archive existing `.i64` -> `<dll>.<YYYYMMDD_HHMMSS>_<pe_ts>.bak.i64`
    [[nodiscard]] static std::string archive_existing_idb(
        std::string_view i64_path,
        std::uint32_t old_pe_timestamp);

private:
    UpdateSessionState* state_{nullptr};
};

} // namespace smartdiff::ida_glue
