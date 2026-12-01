#include <smartdiff/ida/snapshot_collector.hpp>

#include <smartdiff/core/fingerprint.hpp>
#include <smartdiff/core/ptn_signature.hpp>
#include <smartdiff/core/schema_scanner.hpp>
#include <smartdiff/ida/hexrays_abi.hpp>

// IDA SDK headers
#include <pro.h>
#include <ida.hpp>
#include <idp.hpp>
#include <loader.hpp>
#include <kernwin.hpp>
#include <bytes.hpp>
#include <entry.hpp>
#include <fixup.hpp>
#include <funcs.hpp>
#include <gdl.hpp>
#include <hexrays.hpp>
#include <lines.hpp>
#include <moves.hpp>
#include <nalt.hpp>
#include <name.hpp>
#include <segment.hpp>
#include <strlist.hpp>
#include <typeinf.hpp>
#include <ua.hpp>
#include <xref.hpp>

#if defined(SMARTDIFF_HAS_IDAX)
#include <ida/bookmark.hpp>
#include <ida/database.hpp>
#endif

#include <algorithm>
#include <ctime>
#include <filesystem>
#include <format>
#include <set>
#include <unordered_map>

namespace smartdiff::ida_glue {

namespace {

hexdsp_t* g_hexdsp = nullptr;
hexrays_abi::DecompilerLayout g_hr_layout = hexrays_abi::DecompilerLayout::Unknown;

bool ensure_hexrays_handshake() {
    if (g_hexdsp != nullptr && g_hr_layout != hexrays_abi::DecompilerLayout::Unknown) {
        return true;
    }
    char kver[32] = {};
    const ssize_t klen = get_kernel_version(kver, sizeof(kver));
    const auto parsed = klen > 0 ? hexrays_abi::parse_kernel_version(kver) : std::nullopt;
    for (const std::int64_t magic : hexrays_abi::handshake_probe_order(parsed)) {
        hexdsp_t* dummy = nullptr;
        if (callui(ui_broadcast, magic, &dummy, 0).i == hexrays_abi::expected_handshake_reply(magic) &&
            get_hexdsp() != nullptr) {
            g_hexdsp = get_hexdsp();
            g_hr_layout = hexrays_abi::layout_for_accepted_magic(magic, parsed);
            return true;
        }
    }
    return false;
}

std::string iso_utc_now() {
    std::time_t now = std::time(nullptr);
    std::tm tmv{};
#ifdef _WIN32
    gmtime_s(&tmv, &now);
#else
    gmtime_r(&now, &tmv);
#endif
    char buf[32] = {};
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tmv);
    return buf;
}

bool is_power_of_two_or_trivial(std::uint64_t v) noexcept {
    if (v <= 0x100ULL || v == 0xFFFFFFFFULL || v == 0xFFFFFFFFFFFFFFFFULL) return true;
    return (v & (v - 1ULL)) == 0ULL || ((v + 1ULL) & v) == 0ULL;
}

void extract_type_dependencies(const tinfo_t& tif, std::set<std::string>& deps) {
    udt_type_data_t udt;
    if (tif.get_udt_details(&udt)) {
        for (std::size_t i = 0; i < udt.size(); ++i) {
            tinfo_t ft = udt[i].type;
            while (ft.is_ptr() || ft.is_array()) {
                if (ft.is_ptr()) ft = ft.get_pointed_object();
                else ft = ft.get_array_element();
            }
            qstring m_tname;
            if ((ft.is_udt() || ft.is_enum()) && ft.get_type_name(&m_tname) && !m_tname.empty()) {
                deps.insert(m_tname.c_str());
            }
        }
    }
}

} // namespace

std::string current_idb_input_md5() {
    uchar md5[16] = {};
    if (!retrieve_input_file_md5(md5)) return {};
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(32, '0');
    for (int i = 0; i < 16; ++i) {
        out[i * 2 + 0] = kHex[(md5[i] >> 4) & 0x0F];
        out[i * 2 + 1] = kHex[md5[i] & 0x0F];
    }
    return out;
}

std::string current_idb_input_path() {
    char buf[QMAXPATH] = {};
    if (get_input_file_path(buf, sizeof(buf)) > 0) {
        return buf;
    }
    return {};
}

std::string current_idb_database_path() {
    const char* idb = get_path(PATH_TYPE_IDB);
    return idb ? std::string(idb) : std::string{};
}

BinarySnapshot collect_current_idb_snapshot(const CollectOptions& opts) {
    BinarySnapshot snap{};
    snap.input_path = current_idb_input_path();
    snap.module_name = snap.input_path.empty()
        ? "unknown_module"
        : std::filesystem::path(snap.input_path).filename().string();
    snap.created_iso8601 = iso_utc_now();

    qstring proc_name = inf_get_procname();
    snap.arch_name = proc_name.empty() ? "metapc" : proc_name.c_str();
    snap.bitness = inf_is_64bit() ? 64U : 32U;

    const ea_t img_base = get_imagebase();
    snap.pe_digest.valid = true;
    snap.pe_digest.image_base = static_cast<std::uint64_t>(img_base);
    snap.pe_digest.md5_hex = current_idb_input_md5();
    snap.pe_digest.is_64bit = inf_is_64bit();

    if (!snap.input_path.empty() && std::filesystem::exists(snap.input_path)) {
        const auto disk_pe = compute_file_pe_digest(snap.input_path);
        if (disk_pe.valid && disk_pe.md5_hex == snap.pe_digest.md5_hex) {
            snap.pe_digest = disk_pe;
            snap.pe_digest.image_base = static_cast<std::uint64_t>(img_base);
        }
    }

    // 1. Collect Local Types
    if (til_t* idati = get_idati()) {
        const uint32 limit = get_ordinal_limit(idati);
        for (uint32 ord = 1; ord < limit; ++ord) {
            tinfo_t tif;
            if (!tif.get_numbered_type(idati, ord)) continue;
            qstring tname;
            if (!tif.get_type_name(&tname) || tname.empty()) continue;

            qstring decl;
            if (!tif.print(&decl, tname.c_str(),
                           PRTYPE_MULTI | PRTYPE_TYPE | PRTYPE_DEF | PRTYPE_SEMI | PRTYPE_PRAGMA,
                           2, 40)) {
                continue;
            }

            TypeRecord tr{};
            tr.ordinal = ord;
            tr.name = tname.c_str();
            tr.c_declaration = decl.c_str();
            std::set<std::string> deps;
            extract_type_dependencies(tif, deps);
            deps.erase(tr.name);
            tr.dependencies.assign(deps.begin(), deps.end());
            snap.types.push_back(std::move(tr));
        }
    }

    // 2. Collect Segments & Run RTTI / Engine Schema Scanner
    std::vector<MappedSectionView> mapped_secs;
    const int seg_qty = get_segm_qty();
    ea_t max_mapped_ea = img_base;
    for (int i = 0; i < seg_qty; ++i) {
        segment_t* seg = getnseg(i);
        if (!seg || seg->start_ea < img_base) continue;
        if (seg->end_ea > max_mapped_ea) max_mapped_ea = seg->end_ea;
        const asize_t sz = seg->size();
        if (sz == 0 || sz > 256ULL * 1024ULL * 1024ULL) continue;
        if (seg->type == SEG_XTRN || seg->type == SEG_BSS) continue;

        qstring sname;
        get_segm_name(&sname, seg);
        MappedSectionView msv{};
        msv.name = sname.c_str();
        msv.rva = static_cast<std::uint64_t>(seg->start_ea - img_base);
        msv.executable = (seg->perm & SEGPERM_EXEC) != 0;
        msv.writable   = (seg->perm & SEGPERM_WRITE) != 0;
        msv.bytes.resize(static_cast<std::size_t>(sz), 0);
        (void)get_bytes(msv.bytes.data(), static_cast<ssize_t>(sz), seg->start_ea, GMB_READALL);
        mapped_secs.push_back(std::move(msv));
    }
    const std::uint64_t img_span = max_mapped_ea > img_base
        ? static_cast<std::uint64_t>(max_mapped_ea - img_base)
        : 0ULL;
    if (snap.pe_digest.size_of_image == 0) {
        snap.pe_digest.size_of_image = static_cast<std::uint32_t>(img_span);
    }

    if (opts.scan_rtti_and_schemas && !mapped_secs.empty()) {
        snap.schemas = SchemaScanner::scan_image(static_cast<std::uint64_t>(img_base), mapped_secs);
    }

    // 3. Build Import Map & Export Set
    std::unordered_map<ea_t, std::string> import_ea_map;
    const uint imp_mod_qty = get_import_module_qty();
    for (uint m = 0; m < imp_mod_qty; ++m) {
        struct ImpCtx { std::unordered_map<ea_t, std::string>* map; } ctx{&import_ea_map};
        enum_import_names(m, [](ea_t ea, const char* name, uval_t, void* ud) -> int {
            if (name && *name) {
                static_cast<ImpCtx*>(ud)->map->emplace(ea, name);
            }
            return 1;
        }, &ctx);
    }

    std::set<ea_t> exported_eas;
    const size_t entry_qty = get_entry_qty();
    for (size_t i = 0; i < entry_qty; ++i) {
        const uval_t ord = get_entry_ordinal(i);
        const ea_t e_ea = get_entry(ord);
        if (e_ea != BADADDR) exported_eas.insert(e_ea);
    }

    // 4. Enumerate Functions & Map EA -> Function ID
    const size_t fn_qty = get_func_qty();
    snap.functions.reserve(fn_qty);
    std::unordered_map<ea_t, std::uint32_t> ea_to_func_id;
    ea_to_func_id.reserve(fn_qty);
    for (size_t i = 0; i < fn_qty; ++i) {
        func_t* pfn = getn_func(i);
        if (!pfn || pfn->start_ea < img_base) continue;
        const auto fid = static_cast<std::uint32_t>(ea_to_func_id.size() + 1);
        ea_to_func_id[pfn->start_ea] = fid;
    }

    const bool has_hr = opts.collect_decompiler_lvars && ensure_hexrays_handshake();

    for (size_t i = 0; i < fn_qty; ++i) {
        func_t* pfn = getn_func(i);
        if (!pfn || pfn->start_ea < img_base) continue;

        FunctionRecord rec{};
        rec.id = ea_to_func_id[pfn->start_ea];
        rec.rva = static_cast<std::uint64_t>(pfn->start_ea - img_base);
        rec.size_bytes = static_cast<std::uint32_t>(pfn->size());
        rec.is_library_or_thunk = (pfn->flags & (FUNC_LIB | FUNC_THUNK)) != 0;
        rec.is_exported = exported_eas.contains(pfn->start_ea);

        const flags64_t fflags = get_flags(pfn->start_ea);
        rec.is_user_named = has_user_name(fflags);

        qstring fname;
        if (get_func_name(&fname, pfn->start_ea) > 0) {
            rec.name = fname.c_str();
        }
        qstring demangled;
        if (!rec.name.empty() && demangle_name(&demangled, rec.name.c_str(), 0) > 0) {
            rec.demangled_name = demangled.c_str();
        }

        // User function prototype
        tinfo_t f_tif;
        if (get_tinfo(&f_tif, pfn->start_ea)) {
            qstring pdecl;
            if (f_tif.print(&pdecl, rec.name.c_str(), PRTYPE_1LINE | PRTYPE_SEMI)) {
                rec.prototype_decl = pdecl.c_str();
            }
        }

        // Function comments
        qstring cmt_reg, cmt_rpt;
        if (get_func_cmt(&cmt_reg, pfn, false) > 0) rec.comment_regular = cmt_reg.c_str();
        if (get_func_cmt(&cmt_rpt, pfn, true)  > 0) rec.comment_repeatable = cmt_rpt.c_str();

        // Raw bytes + relocation mask (combine IDA fixups + x64 instruction reloc mask)
        if (rec.size_bytes > 0 && rec.size_bytes <= 512U * 1024U) {
            std::vector<std::uint8_t> raw(rec.size_bytes, 0);
            if (get_bytes(raw.data(), static_cast<ssize_t>(raw.size()), pfn->start_ea, GMB_READALL) > 0) {
                auto mask = build_x64_reloc_mask(raw, static_cast<std::uint64_t>(img_base), img_span);
                for (ea_t fx = get_next_fixup_ea(pfn->start_ea);
                     fx != BADADDR && fx < pfn->end_ea;
                     fx = get_next_fixup_ea(fx + 1)) {
                    const asize_t fx_sz = std::min<asize_t>(8, pfn->end_ea - fx);
                    const std::size_t rel = static_cast<std::size_t>(fx - pfn->start_ea);
                    for (std::size_t b = 0; b < fx_sz && rel + b < mask.size(); ++b) {
                        mask[rel + b] = 0x00U;
                    }
                }
                rec.reloc_masked_hash = compute_reloc_masked_hash(raw, mask);
            }
        }

        // FlowChart CFG + Instructions + Xrefs
        qflow_chart_t fc(nullptr, pfn, pfn->start_ea, pfn->end_ea, FC_NOEXT);
        rec.bb_count = static_cast<std::uint32_t>(fc.size());

        std::vector<BasicBlockSummary> bbs;
        std::vector<std::pair<std::uint32_t, std::uint32_t>> cfg_edges;
        std::vector<InsnToken> insn_tokens;
        std::vector<InsnToken> norm_tokens;
        std::set<std::string> uniq_strings, uniq_imports;
        std::set<std::uint64_t> uniq_consts;

        bbs.reserve(fc.size());
        for (int bi = 0; bi < fc.size(); ++bi) {
            const qbasic_block_t& bb = fc.blocks[bi];
            const int nsucc = fc.nsucc(bi);
            for (int si = 0; si < nsucc; ++si) {
                const int dst = fc.succ(bi, si);
                if (dst >= 0 && dst < fc.size()) {
                    cfg_edges.emplace_back(static_cast<std::uint32_t>(bi), static_cast<std::uint32_t>(dst));
                }
            }

            std::uint16_t bb_insns = 0;
            std::uint16_t term_kind = nsucc > 1 ? 1U : (nsucc == 0 ? 3U : 0U);
            std::vector<InsnToken> bb_toks;

            ea_t ea = bb.start_ea;
            while (ea < bb.end_ea && ea != BADADDR) {
                insn_t insn;
                const int ilen = decode_insn(&insn, ea);
                if (ilen <= 0) {
                    ea = next_head(ea, bb.end_ea);
                    if (ea == BADADDR) break;
                    continue;
                }
                ++bb_insns;
                ++rec.insn_count;

                InsnToken tok{};
                tok.opcode_cat  = static_cast<std::uint16_t>(insn.itype / 8U);
                tok.mnemonic_id = insn.itype;
                tok.op0_kind    = static_cast<std::uint8_t>(insn.ops[0].type);
                tok.op1_kind    = static_cast<std::uint8_t>(insn.ops[1].type);
                tok.op2_kind    = static_cast<std::uint8_t>(insn.ops[2].type);
                tok.width_bytes = static_cast<std::uint8_t>(std::min(ilen, 15));
                bb_toks.push_back(tok);
                insn_tokens.push_back(tok);

                const bool is_call_i = is_call_insn(insn);
                if (is_call_i || is_ret_insn(insn) || insn.ops[0].type != o_void) {
                    norm_tokens.push_back(tok);
                }

                // Per-instruction user comments (skip function entry which is already captured)
                if (ea > pfn->start_ea && ea < pfn->end_ea) {
                    qstring icmt;
                    if (get_cmt(&icmt, ea, false) > 0 && !icmt.empty()) {
                        rec.line_comments.push_back(RvaComment{
                            static_cast<std::uint32_t>(ea - pfn->start_ea), false, icmt.c_str()});
                    }
                    if (get_cmt(&icmt, ea, true) > 0 && !icmt.empty()) {
                        rec.line_comments.push_back(RvaComment{
                            static_cast<std::uint32_t>(ea - pfn->start_ea), true, icmt.c_str()});
                    }
                }

                // Inspect operands for field offsets & constants
                for (int oi = 0; oi < UA_MAXOP; ++oi) {
                    const op_t& op = insn.ops[oi];
                    if (op.type == o_void) break;

                    if (op.type == o_displ && op.addr >= 4 && op.addr <= 0x10000ULL) {
                        // Exclude RSP/RBP stack-frame accesses (x86/x64 reg 4 = sp, 5 = bp)
                        if (op.reg != 4 && op.reg != 5) {
                            FieldAccessSig fa{};
                            fa.byte_offset = static_cast<std::uint32_t>(op.addr);
                            fa.access_size = static_cast<std::uint8_t>(get_dtype_size(op.dtype));
                            fa.is_write    = (oi == 0 && !is_call_i);
                            fa.is_vcall    = is_call_i;
                            rec.field_accesses.push_back(fa);
                        }
                    } else if (op.type == o_imm) {
                        const auto val = static_cast<std::uint64_t>(op.value);
                        if (!is_power_of_two_or_trivial(val) &&
                            !(val >= static_cast<std::uint64_t>(img_base) &&
                              val < static_cast<std::uint64_t>(img_base) + img_span)) {
                            uniq_consts.insert(val);
                        }
                    }
                }

                // Code & Data Xrefs from instruction
                xrefblk_t xb;
                for (bool ok = xb.first_from(ea, XREF_FAR); ok; ok = xb.next_from()) {
                    if (xb.iscode) {
                        if (auto imp_it = import_ea_map.find(xb.to); imp_it != import_ea_map.end()) {
                            uniq_imports.insert(imp_it->second);
                        } else if (auto fn_it = ea_to_func_id.find(xb.to);
                                   fn_it != ea_to_func_id.end() && ea >= pfn->start_ea && ea < pfn->end_ea) {
                            rec.callees.push_back(CallSiteEdge{
                                static_cast<std::uint32_t>(ea - pfn->start_ea), fn_it->second});
                        }
                    } else {
                        if (auto imp_it = import_ea_map.find(xb.to); imp_it != import_ea_map.end()) {
                            uniq_imports.insert(imp_it->second);
                        } else if (is_strlit(get_flags(xb.to))) {
                            qstring lit;
                            if (get_strlit_contents(&lit, xb.to, -1, STRTYPE_C) > 0 && lit.length() >= 3) {
                                uniq_strings.insert(lit.c_str());
                            }
                        }
                    }
                }

                ea += ilen;
            }

            bbs.push_back(BasicBlockSummary{
                .rel_start = bb.start_ea >= pfn->start_ea ? static_cast<std::uint32_t>(bb.start_ea - pfn->start_ea) : 0U,
                .byte_size = static_cast<std::uint32_t>(bb.size()),
                .insn_count = bb_insns,
                .terminator_kind = term_kind,
                .insn_shape_hash = compute_insn_shape_hash(bb_toks)
            });
        }

        rec.edge_count           = static_cast<std::uint32_t>(cfg_edges.size());
        rec.shape_hash           = compute_insn_shape_hash(insn_tokens);
        rec.cfg_wl2_hash         = compute_cfg_wl2_hash(bbs, cfg_edges);
        rec.normalized_body_hash = compute_normalized_mutation_hash(norm_tokens);
        rec.md_index             = compute_md_index(bbs, cfg_edges);
        rec.string_refs.assign(uniq_strings.begin(), uniq_strings.end());
        rec.import_calls.assign(uniq_imports.begin(), uniq_imports.end());
        rec.rare_constants.assign(uniq_consts.begin(), uniq_consts.end());
        rec.idiom_tags      = detect_algorithmic_idioms(
            rec.rare_constants, rec.import_calls, rec.string_refs, rec.field_accesses);
        rec.sdr_bits        = compute_function_sdr(
            insn_tokens, rec.field_accesses, rec.rare_constants, rec.import_calls, rec.string_refs);
        rec.ptn_summary     = build_ptn_summary(rec);

        // Read saved Hex-Rays user lvars straight from netnodes (fast, zero full decompilation cost!)
        if (has_hr) {
            lvar_uservec_t lvinf;
            if (restore_user_lvar_settings(&lvinf, pfn->start_ea)) {
                for (const lvar_saved_info_t& lv : lvinf.lvvec) {
                    if (lv.name.empty() && lv.type.empty()) continue;
                    PortableLvar plv{};
                    if (lv.ll.is_reg_var()) {
                        plv.kind = LvarLocationKind::Register;
                        plv.reg_id = lv.ll.get_reg1();
                    } else if (lv.ll.is_stk_var()) {
                        plv.kind = LvarLocationKind::Stack;
                        plv.stack_offset = lv.ll.get_stkoff();
                    }
                    if (lv.ll.defea != BADADDR && lv.ll.defea >= pfn->start_ea && lv.ll.defea < pfn->end_ea) {
                        plv.def_func_offset = static_cast<std::uint32_t>(lv.ll.defea - pfn->start_ea);
                    }
                    plv.name = lv.name.c_str();
                    if (!lv.type.empty()) {
                        qstring tstr;
                        if (lv.type.print(&tstr)) plv.type_decl = tstr.c_str();
                    }
                    rec.lvars.push_back(std::move(plv));
                }
            }

            if (opts.decompile_user_named_functions && rec.is_user_named && !rec.is_library_or_thunk) {
                hexrays_failure_t hf;
                if (cfuncptr_t cfunc = decompile(pfn, &hf, DECOMP_NO_WAIT)) {
                    const strvec_t& sv = cfunc->get_pseudocode();
                    std::string pseudo;
                    for (size_t li = 0; li < sv.size(); ++li) {
                        qstring clean;
                        tag_remove(&clean, sv[li].line);
                        pseudo += clean.c_str();
                        pseudo.push_back('\n');
                    }
                    rec.pseudocode_text = std::move(pseudo);
                }
            }
        }

        snap.functions.push_back(std::move(rec));
    }

    // Bind RTTI / Schema vtable slot anchors onto FunctionRecords
    if (!snap.schemas.empty()) {
        SchemaScanner::attach_vtable_anchors(snap.schemas, snap.functions);
    }

    // 5. Collect user-named Globals & Bookmarks
    const size_t nlist_sz = get_nlist_size();
    for (size_t i = 0; i < nlist_sz; ++i) {
        const ea_t ea = get_nlist_ea(i);
        if (ea < img_base || get_func(ea) != nullptr) continue;
        if (!has_user_name(get_flags(ea))) continue;
        const char* nm = get_nlist_name(i);
        if (!nm || !is_meaningful_function_name(nm)) continue;

        GlobalDataRecord gr{};
        gr.rva = static_cast<std::uint64_t>(ea - img_base);
        gr.name = nm;
        tinfo_t gtif;
        if (get_tinfo(&gtif, ea)) {
            qstring gd;
            if (gtif.print(&gd)) gr.type_decl = gd.c_str();
        }
        qstring gcmt;
        if (get_cmt(&gcmt, ea, false) > 0) gr.comment = gcmt.c_str();
        snap.globals.push_back(std::move(gr));
    }

#if defined(SMARTDIFF_HAS_IDAX)
    if (auto bms = ida::bookmark::all()) {
        for (const auto& b : *bms) {
            if (b.address >= static_cast<ida::Address>(img_base)) {
                snap.bookmarks.push_back(PortableBookmark{
                    static_cast<std::uint64_t>(b.address - static_cast<ida::Address>(img_base)),
                    b.description
                });
            }
        }
    }
#endif

    return snap;
}

} // namespace smartdiff::ida_glue
