#include <smartdiff/ida/microcode_deobf.hpp>
#include <smartdiff/ida/migrator.hpp>
#include <smartdiff/ida/ui_panels.hpp>
#include <smartdiff/ida/update_interceptor.hpp>
#include <smartdiff/ida/vmp_bridge.hpp>

#include <pro.h>
#include <ida.hpp>
#include <idp.hpp>
#include <kernwin.hpp>
#include <loader.hpp>

#include <memory>

namespace smartdiff::ida_glue {

namespace {

constexpr const char* kActSmartOpen   = "smartdiff:smart_open";
constexpr const char* kActHybridSearch = "smartdiff:hybrid_search";
constexpr const char* kActFindSimilar = "smartdiff:find_similar";
constexpr const char* kActDonorDiff   = "smartdiff:donor_diff";
constexpr const char* kActImportSchema = "smartdiff:import_schemas";
constexpr const char* kActImportDevirt = "smartdiff:vmp_import_devirt";
constexpr const char* kActLiftVmp     = "smartdiff:vmp_lift_current";
constexpr const char* kActSettings    = "smartdiff:settings";

struct ActionCallbackHandler final : public action_handler_t {
    std::function<void()> fn;
    explicit ActionCallbackHandler(std::function<void()> f) : fn(std::move(f)) {}
    int idaapi activate(action_activation_ctx_t*) override {
        if (fn) fn();
        return 1;
    }
    action_state_t idaapi update(action_update_ctx_t*) override {
        return AST_ENABLE_ALWAYS;
    }
};

class SmartDiffPlugmod final : public plugmod_t, public event_listener_t {
public:
    UpdateSessionState    state{};
    UpdateInterceptor     interceptor{&state};
    MicrocodeDeobfManager microcode_deobf{};

    ActionCallbackHandler act_open{[this]() { (void)interceptor.handle_smart_open_dialog(); }};
    ActionCallbackHandler act_search{[this]() { UiPanels::show_hybrid_search_dialog(&state); }};
    ActionCallbackHandler act_similar{[this]() { UiPanels::show_similar_functions_for_current_ea(&state); }};
    ActionCallbackHandler act_diff{[this]() { interceptor.run_interactive_donor_diff(); }};
    ActionCallbackHandler act_schemas{[this]() {
        state.ensure_active_index(false);
        const std::size_t n = Migrator::import_schemas_to_local_types(state.active_snapshot.schemas);
        info("SmartDiff: Imported %zu Engine Schema / RTTI struct definitions into Local Types.", n);
    }};
    ActionCallbackHandler act_import_devirt{[this]() {
        (void)VmpBridge::import_devirt_file_dialog(state.config);
    }};
    ActionCallbackHandler act_lift_vmp{[this]() {
        (void)VmpBridge::lift_current_function(state.config);
    }};
    ActionCallbackHandler act_cfg{[this]() {
        if (UiPanels::show_settings_dialog(&state.config)) {
            (void)microcode_deobf.install(state.config.enable_microcode_deobf);
            microcode_deobf.set_enabled(state.config.enable_microcode_deobf);
        }
    }};

    SmartDiffPlugmod() {
        state.config = SmartDiffConfig::load_or_default();
        const bool hr_hooked = microcode_deobf.install(state.config.enable_microcode_deobf);
        (void)VmpBridge::install_hexrays_hook();
        hook_event_listener(HT_UI, this);
        hook_event_listener(HT_IDB, this);
        register_ui_actions();
        msg("[SmartDiff 1.0.1] Initialized (IDA 9.3-9.5 C++23 Engine | Auto>=%.0f%%, Review>=%.0f%% | MicroDeobf=%s)\n",
            state.config.auto_apply_threshold * 100.0,
            state.config.review_threshold * 100.0,
            hr_hooked ? (state.config.enable_microcode_deobf ? "ON" : "OFF") : "deferred");
    }

    ~SmartDiffPlugmod() override {
        VmpBridge::remove_hexrays_hook();
        microcode_deobf.uninstall();
        unregister_ui_actions();
        unhook_event_listener(HT_IDB, this);
        unhook_event_listener(HT_UI, this);
    }

    bool idaapi run(size_t arg) override {
        switch (arg) {
            case 1:  (void)interceptor.handle_smart_open_dialog(); break;
            case 2:  interceptor.run_interactive_donor_diff(); break;
            case 3:  UiPanels::show_similar_functions_for_current_ea(&state); break;
            case 4:
                if (UiPanels::show_settings_dialog(&state.config)) {
                    (void)microcode_deobf.install(state.config.enable_microcode_deobf);
                    microcode_deobf.set_enabled(state.config.enable_microcode_deobf);
                }
                break;
            case 5:  (void)VmpBridge::import_devirt_file_dialog(state.config); break;
            case 6:  (void)VmpBridge::lift_current_function(state.config); break;
            default: UiPanels::show_hybrid_search_dialog(&state); break;
        }
        return true;
    }

    ssize_t idaapi on_event(ssize_t code, va_list va) override {
        // Note: HT_UI and HT_IDB share on_event; inspect active notification ranges safely.
        if (code == ui_database_inited) {
            const int is_new = va_arg(va, int);
            (void)microcode_deobf.install(state.config.enable_microcode_deobf);
            (void)VmpBridge::install_hexrays_hook();
            interceptor.on_database_inited(is_new != 0);
        } else if (code == ui_saving) {
            if (state.config.auto_save_sdiff_on_close && inf_get_baseaddr() != BADADDR) {
                state.save_active_sidecar();
            }
        } else if (code == ui_finish_populating_widget_popup) {
            TWidget* widget = va_arg(va, TWidget*);
            TPopupMenu* popup = va_arg(va, TPopupMenu*);
            const int wtype = get_widget_type(widget);
            if (wtype == BWN_DISASM || wtype == BWN_PSEUDOCODE) {
                attach_action_to_popup(widget, popup, kActHybridSearch, "SmartDiff/");
                attach_action_to_popup(widget, popup, kActFindSimilar,  "SmartDiff/");
                attach_action_to_popup(widget, popup, kActDonorDiff,    "SmartDiff/");
                attach_action_to_popup(widget, popup, kActImportSchema, "SmartDiff/");
                attach_action_to_popup(widget, popup, kActImportDevirt, "SmartDiff/");
                attach_action_to_popup(widget, popup, kActLiftVmp,      "SmartDiff/");
                attach_action_to_popup(widget, popup, kActSettings,     "SmartDiff/");
            }
        } else if (code == idb_event::auto_empty_finally) {
            (void)microcode_deobf.install(state.config.enable_microcode_deobf);
            (void)VmpBridge::install_hexrays_hook();
            interceptor.on_auto_analysis_complete();
        }
        return 0;
    }

private:
    void register_ui_actions() {
        const action_desc_t d_open = ACTION_DESC_LITERAL_PLUGMOD(
            kActSmartOpen, "SmartDiff: Smart Open / Update DLL...", &act_open, this,
            "Ctrl+Shift+U", "Open updated binary, archive old .i64, and auto-migrate symbols by threshold", -1);
        const action_desc_t d_search = ACTION_DESC_LITERAL_PLUGMOD(
            kActHybridSearch, "SmartDiff: Instant Hybrid Search (Semantic + Schema + Offset)...", &act_search, this,
            "Ctrl+Shift+F", "Search functions by semantics, idioms, RTTI/Schema classes, or +0xOffset", -1);
        const action_desc_t d_sim = ACTION_DESC_LITERAL_PLUGMOD(
            kActFindSimilar, "SmartDiff: Find Similar Functions (SDR + PTN)", &act_similar, this,
            "Ctrl+Shift+S", "Find structurally and semantically similar functions in current binary", -1);
        const action_desc_t d_diff = ACTION_DESC_LITERAL_PLUGMOD(
            kActDonorDiff, "SmartDiff: Diff & Migrate from Donor (.i64 / .sdiff)...", &act_diff, this,
            "Ctrl+Alt+D", "Run 5-stage fast cascade diff and threshold migration from another DB", -1);
        const action_desc_t d_sch = ACTION_DESC_LITERAL_PLUGMOD(
            kActImportSchema, "SmartDiff: Import Discovered Schemas to Local Types", &act_schemas, this,
            nullptr, "Generate and import C structs from discovered Engine Schema tables", -1);
        const action_desc_t d_vmp_imp = ACTION_DESC_LITERAL_PLUGMOD(
            kActImportDevirt, "SmartDiff: Import VMPLift CFG (devirt.json)...", &act_import_devirt, this,
            nullptr, "Annotate VMENTER/blocks/CFG edges and view recovered VM Pseudo-C from VMPLift devirt.json", -1);
        const action_desc_t d_vmp_lift = ACTION_DESC_LITERAL_PLUGMOD(
            kActLiftVmp, "SmartDiff: Run VMPLift CFG Lift on Current Function...", &act_lift_vmp, this,
            "Ctrl+Shift+V", "Invoke vmp-lift.exe on current VMENTER and import multi-path CFG into IDA", -1);
        const action_desc_t d_cfg = ACTION_DESC_LITERAL_PLUGMOD(
            kActSettings, "SmartDiff: Threshold & Profile Settings...", &act_cfg, this,
            nullptr, "Configure auto-apply / review thresholds and update automation", -1);

        register_action(d_open);
        register_action(d_search);
        register_action(d_sim);
        register_action(d_diff);
        register_action(d_sch);
        register_action(d_vmp_imp);
        register_action(d_vmp_lift);
        register_action(d_cfg);

        attach_action_to_menu("File/Open", kActSmartOpen, SETMENU_APP);
        attach_action_to_menu("Search/",   kActHybridSearch, SETMENU_APP);
        attach_action_to_menu("Edit/Plugins/", kActDonorDiff, SETMENU_APP);
        attach_action_to_menu("Edit/Plugins/", kActImportDevirt, SETMENU_APP);
        attach_action_to_menu("Edit/Plugins/", kActLiftVmp, SETMENU_APP);
        attach_action_to_menu("Edit/Plugins/", kActSettings, SETMENU_APP);
    }

    void unregister_ui_actions() {
        unregister_action(kActSmartOpen);
        unregister_action(kActHybridSearch);
        unregister_action(kActFindSimilar);
        unregister_action(kActDonorDiff);
        unregister_action(kActImportSchema);
        unregister_action(kActImportDevirt);
        unregister_action(kActLiftVmp);
        unregister_action(kActSettings);
    }
};

plugmod_t* idaapi init_smartdiff() {
    return new SmartDiffPlugmod();
}

} // namespace

} // namespace smartdiff::ida_glue

plugin_t PLUGIN = {
    IDP_INTERFACE_VERSION,
    PLUGIN_MULTI | PLUGIN_FIX | PLUGIN_MOD,
    smartdiff::ida_glue::init_smartdiff,
    nullptr,
    nullptr,
    "SmartDiff: Fast C++23 Cascade BinDiff + Auto-Update Migrator + Semantic/Schema Search",
    "SmartDiff for IDA Pro 9.3-9.5+",
    "SmartDiff: Hybrid Search & Updater",
    "Alt-Shift-D"
};
