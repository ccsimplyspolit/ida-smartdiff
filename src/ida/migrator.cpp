#include <smartdiff/ida/migrator.hpp>
#include <smartdiff/ida/hexrays_abi.hpp>

#include <pro.h>
#include <ida.hpp>
#include <bytes.hpp>
#include <funcs.hpp>
#include <hexrays.hpp>
#include <kernwin.hpp>
#include <name.hpp>
#include <typeinf.hpp>
#include <undo.hpp>

#if defined(SMARTDIFF_HAS_IDAX)
#include <ida/bookmark.hpp>
#include <ida/undo.hpp>
#endif

#include <algorithm>
#include <format>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace smartdiff::ida_glue {

namespace {

bool ensure_hr_for_lvars() {
    if (get_hexdsp() != nullptr) return true;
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

std::vector<const TypeRecord*> topo_sort_types(const std::vector<TypeRecord>& types) {
    std::unordered_map<std::string_view, const TypeRecord*> by_name;
    for (const auto& t : types) by_name[t.name] = &t;

    std::unordered_set<std::string_view> visited;
    std::vector<const TypeRecord*> ordered;
    ordered.reserve(types.size());

    auto dfs = [&](auto& self, const TypeRecord* tr) -> void {
        if (!tr || visited.contains(tr->name)) return;
        visited.insert(tr->name);
        for (const auto& dep : tr->dependencies) {
            if (auto it = by_name.find(dep); it != by_name.end()) {
                self(self, it->second);
            }
        }
        ordered.push_back(tr);
    };

    for (const auto& t : types) {
        dfs(dfs, &t);
    }
    return ordered;
}

} // namespace

MigrationSummary Migrator::apply_matches(
    const BinarySnapshot& old_snap,
    const BinarySnapshot& new_snap,
    std::span<const FunctionMatch> matches,
    const SmartDiffConfig& config,
    std::string_view undo_label) {
    MigrationSummary sum{};

    // 1. Create single atomic IDA Undo point so Ctrl+Z reverts the entire migration
#if defined(SMARTDIFF_HAS_IDAX)
    if (auto u = ida::undo::create_point("smartdiff_migrate", undo_label); u && *u) {
        sum.undo_point_created = true;
    }
#else
    const std::string lbl(undo_label);
    sum.undo_point_created = create_undo_point(lbl.c_str(), lbl.size());
#endif

    const ea_t img_base = get_imagebase();
    til_t* idati = get_idati();

    // 2. Topologically sort & import Local Types first (so prototypes & lvars resolve custom structs!)
    if (config.migrate_types && idati != nullptr && !old_snap.types.empty()) {
        const auto sorted_types = topo_sort_types(old_snap.types);
        std::string header_batch;
        // Forward-declare structs/unions first to break pointer cycles cleanly
        for (const auto* tr : sorted_types) {
            if (tr->c_declaration.starts_with("struct ")) {
                header_batch += std::format("struct {};\n", tr->name);
            } else if (tr->c_declaration.starts_with("union ")) {
                header_batch += std::format("union {};\n", tr->name);
            }
        }
        for (const auto* tr : sorted_types) {
            header_batch += tr->c_declaration;
            if (!tr->c_declaration.ends_with(';')) header_batch.push_back(';');
            header_batch.push_back('\n');
        }
        if (!header_batch.empty()) {
            const int errs = parse_decls(idati, header_batch.c_str(), nullptr, HTI_DCL | HTI_PAKDEF);
            if (errs == 0) {
                sum.types_imported = sorted_types.size();
            } else {
                // Fallback: apply type-by-type so one malformed declaration doesn't block all types
                for (const auto* tr : sorted_types) {
                    std::string single = tr->c_declaration;
                    if (!single.ends_with(';')) single.push_back(';');
                    if (parse_decls(idati, single.c_str(), nullptr, HTI_DCL | HTI_PAKDEF) == 0) {
                        ++sum.types_imported;
                    }
                }
            }
        }
    }

    const bool can_apply_lvars = config.migrate_lvars && ensure_hr_for_lvars();

    // 3. Apply per-function symbols, prototypes, comments, and Hex-Rays local variables
    for (const auto& m : matches) {
        const FunctionRecord* ofn = old_snap.find_by_id(m.old_func_id);
        const FunctionRecord* nfn = new_snap.find_by_id(m.new_func_id);
        if (!ofn || !nfn) continue;

        const ea_t target_ea = img_base + static_cast<ea_t>(nfn->rva);
        func_t* pfn = get_func(target_ea);
        if (!pfn) continue;

        // 3a. Function Name
        if (config.migrate_names && is_meaningful_function_name(ofn->name)) {
            const bool target_already_user = has_user_name(get_flags(target_ea));
            if (!target_already_user || config.overwrite_existing_user_names) {
                if (set_name(target_ea, ofn->name.c_str(), SN_NOCHECK | SN_NOWARN | SN_FORCE)) {
                    ++sum.names_applied;
                }
            }
        }

        // 3b. Function Prototype
        if (config.migrate_prototypes && !ofn->prototype_decl.empty() && idati != nullptr) {
            std::string proto = ofn->prototype_decl;
            if (!proto.ends_with(';')) proto.push_back(';');
            if (apply_cdecl(idati, target_ea, proto.c_str(), TINFO_DEFINITE)) {
                ++sum.prototypes_applied;
            }
        }

        // 3c. Function & Per-Instruction Comments
        if (config.migrate_comments) {
            if (!ofn->comment_regular.empty()) {
                if (set_func_cmt(pfn, ofn->comment_regular.c_str(), false)) ++sum.comments_applied;
            }
            if (!ofn->comment_repeatable.empty()) {
                if (set_func_cmt(pfn, ofn->comment_repeatable.c_str(), true)) ++sum.comments_applied;
            }
            if (m.delta_size == 0) {
                for (const auto& lc : ofn->line_comments) {
                    const ea_t cea = target_ea + lc.func_offset;
                    if (cea >= target_ea && cea < pfn->end_ea && set_cmt(cea, lc.text.c_str(), lc.repeatable)) {
                        ++sum.comments_applied;
                    }
                }
            }
        }

        // 3d. Hex-Rays Decompiler User Local Variables
        if (can_apply_lvars && !ofn->lvars.empty()) {
            user_lvar_modifier_t* mod_unused = nullptr;
            (void)mod_unused;

            struct SmartLvarMod : public user_lvar_modifier_t {
                const FunctionRecord* src_fn{nullptr};
                ea_t base_ea{0};
                til_t* til{nullptr};
                std::size_t applied{0};

                bool idaapi modify_lvars(lvar_uservec_t* lvinf) override {
                    bool changed = false;
                    for (const auto& plv : src_fn->lvars) {
                        lvar_saved_info_t info;
                        info.ll.defea = plv.def_func_offset > 0 ? (base_ea + plv.def_func_offset) : BADADDR;
                        if (plv.kind == LvarLocationKind::Register) {
                            info.ll.location = vdloc_t();
                            info.ll.location.set_reg1(plv.reg_id);
                        } else if (plv.kind == LvarLocationKind::Stack) {
                            info.ll.location = vdloc_t();
                            info.ll.location.set_stkoff(plv.stack_offset);
                        } else {
                            continue;
                        }
                        if (!plv.name.empty()) info.name = plv.name.c_str();
                        if (!plv.type_decl.empty() && til != nullptr) {
                            tinfo_t lt;
                            qstring dummy_name;
                            std::string decl = plv.type_decl + ";";
                            if (parse_decl(&lt, &dummy_name, til, decl.c_str(), PT_SIL | PT_TYP)) {
                                info.type = lt;
                            }
                        }
                        lvinf->lvvec.push_back(std::move(info));
                        ++applied;
                        changed = true;
                    }
                    return changed;
                }
            };

            SmartLvarMod modifier;
            modifier.src_fn = ofn;
            modifier.base_ea = target_ea;
            modifier.til = idati;
            if (modify_user_lvars(target_ea, modifier)) {
                sum.lvars_applied += modifier.applied;
                mark_cfunc_dirty(target_ea);
            }
        }
    }

    // 4. Apply matched RTTI VTable names onto new vtable RVAs
    if (config.migrate_globals) {
        for (const auto& sc : new_snap.schemas) {
            if (sc.vtable_rva == 0 || sc.class_name.empty()) continue;
            const ea_t vt_ea = img_base + static_cast<ea_t>(sc.vtable_rva);
            if (!has_user_name(get_flags(vt_ea))) {
                std::string clean_vt = "vftable_" + sc.class_name;
                for (char& c : clean_vt) {
                    if (c == ':' || c == '<' || c == '>' || c == ' ') c = '_';
                }
                if (set_name(vt_ea, clean_vt.c_str(), SN_NOCHECK | SN_NOWARN | SN_FORCE)) {
                    ++sum.globals_applied;
                }
            }
        }
    }

    // 5. Bookmarks mapped onto matched functions
#if defined(SMARTDIFF_HAS_IDAX)
    if (config.migrate_bookmarks && !old_snap.bookmarks.empty()) {
        std::unordered_map<std::uint64_t, std::uint64_t> old_rva_to_new_rva;
        for (const auto& m : matches) {
            old_rva_to_new_rva[m.old_rva] = m.new_rva;
        }
        for (const auto& bm : old_snap.bookmarks) {
            if (auto it = old_rva_to_new_rva.find(bm.rva); it != old_rva_to_new_rva.end()) {
                const auto dst = static_cast<ida::Address>(img_base) + it->second;
                if (ida::bookmark::set(dst, bm.description)) {
                    ++sum.bookmarks_applied;
                }
            }
        }
    }
#endif

    refresh_idaview_anyway();
    return sum;
}

std::size_t Migrator::import_schemas_to_local_types(std::span<const SchemaClass> schemas) {
    til_t* idati = get_idati();
    if (!idati || schemas.empty()) return 0;

    std::size_t imported = 0;
    for (const auto& sc : schemas) {
        if (sc.fields.empty()) continue;
        const std::string c_decl = sc.render_c_struct();
        if (parse_decls(idati, c_decl.c_str(), nullptr, HTI_DCL | HTI_PAKDEF) == 0) {
            ++imported;
        }
    }
    refresh_idaview_anyway();
    return imported;
}

} // namespace smartdiff::ida_glue
