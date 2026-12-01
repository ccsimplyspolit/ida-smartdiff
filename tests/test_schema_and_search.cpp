#include "test_harness.hpp"

#include <smartdiff/core/config.hpp>
#include <smartdiff/core/fingerprint.hpp>
#include <smartdiff/core/llm_advisor.hpp>
#include <smartdiff/core/process_utils.hpp>
#include <smartdiff/core/ptn_signature.hpp>
#include <smartdiff/core/schema_scanner.hpp>
#include <smartdiff/core/sdiff_store.hpp>
#include <smartdiff/core/search_engine.hpp>
#include <smartdiff/core/vmp_report.hpp>

#include <cstring>
#include <filesystem>

using namespace smartdiff;

SD_TEST(msvc_rtti_and_engine_schema_scanner) {
    constexpr std::uint64_t kBase = 0x180000000ULL;

    MappedSectionView text_sec{};
    text_sec.name = ".text";
    text_sec.rva = 0x1000;
    text_sec.executable = true;
    text_sec.bytes.resize(0x400, 0xC3); // valid exec region 0x1000..0x1400

    MappedSectionView rdata_sec{};
    rdata_sec.name = ".rdata";
    rdata_sec.rva = 0x2000;
    rdata_sec.executable = false;
    rdata_sec.bytes.resize(0x800, 0);

    auto write_u32 = [&](std::size_t off, std::uint32_t v) { std::memcpy(rdata_sec.bytes.data() + off, &v, 4); };
    auto write_u16 = [&](std::size_t off, std::uint16_t v) { std::memcpy(rdata_sec.bytes.data() + off, &v, 2); };
    auto write_u64 = [&](std::size_t off, std::uint64_t v) { std::memcpy(rdata_sec.bytes.data() + off, &v, 8); };
    auto write_str = [&](std::size_t off, const char* s) { std::memcpy(rdata_sec.bytes.data() + off, s, std::strlen(s) + 1); };

    // 1. Synthetic MSVC x64 RTTI for `game::PlayerPawn`
    // TypeDescriptor at RVA 0x2020 (off 0x20): +0x10 = ".?AVPlayerPawn@game@@"
    write_str(0x20 + 0x10, ".?AVPlayerPawn@game@@");
    // CompleteObjectLocator at RVA 0x2080 (off 0x80): sig=1, offset=0, cd=0, pTD=0x2020, pCHD=0, pSelf=0x2080
    write_u32(0x80 + 0x00, 1U);
    write_u32(0x80 + 0x0C, 0x2020U);
    write_u32(0x80 + 0x14, 0x2080U);
    // VTable meta-pointer at RVA 0x2100 (off 0x100) -> COL VA, followed by 2 methods at 0x1040, 0x1080
    write_u64(0x100, kBase + 0x2080ULL);
    write_u64(0x108, kBase + 0x1040ULL);
    write_u64(0x110, kBase + 0x1080ULL);

    // 2. Synthetic Engine Schema class `C_BaseEntity` with fields `m_iHealth (+0x148)` and `m_vecOrigin (+0x160)`
    write_str(0x200, "C_BaseEntity");
    write_str(0x220, "client.dll");
    write_str(0x240, "m_iHealth");
    write_str(0x260, "int32_t");
    write_str(0x280, "m_vecOrigin");
    write_str(0x2A0, "Vector3");

    // Field array at off 0x300 (RVA 0x2300): 2 * 24 bytes
    write_u64(0x300 + 0,  kBase + 0x2240ULL);
    write_u64(0x300 + 8,  kBase + 0x2260ULL);
    write_u32(0x300 + 16, 0x148U);
    write_u32(0x300 + 20, 4U);

    write_u64(0x318 + 0,  kBase + 0x2280ULL);
    write_u64(0x318 + 8,  kBase + 0x22A0ULL);
    write_u32(0x318 + 16, 0x160U);
    write_u32(0x318 + 20, 12U);

    // Class descriptor at off 0x380 (RVA 0x2380)
    write_u64(0x380 + 8,  kBase + 0x2200ULL); // class_name_va
    write_u64(0x380 + 16, kBase + 0x2220ULL); // scope_va
    write_u32(0x380 + 24, 0x200U);            // size_bytes
    write_u16(0x380 + 28, 2U);                // field_count
    write_u64(0x380 + 32, kBase + 0x2300ULL); // fields_array_va

    std::vector<MappedSectionView> secs = {text_sec, rdata_sec};
    const auto schemas = SchemaScanner::scan_image(kBase, secs);
    SD_ASSERT(schemas.size() == 2);

    bool found_rtti = false, found_engine = false;
    for (const auto& sc : schemas) {
        if (sc.class_name == "game::PlayerPawn") {
            found_rtti = true;
            SD_ASSERT(sc.vtable_rva == 0x2108ULL);
            SD_ASSERT(sc.vtable_method_rvas.size() == 2 && sc.vtable_method_rvas[0] == 0x1040ULL);
        }
        if (sc.class_name == "C_BaseEntity") {
            found_engine = true;
            SD_ASSERT(sc.fields.size() == 2 && sc.fields[0].byte_offset == 0x148U);
            const std::string c_hdr = sc.render_c_struct();
            SD_ASSERT(c_hdr.find("int32_t m_iHealth; // +0x148") != std::string::npos);
        }
    }
    SD_ASSERT(found_rtti && found_engine);

    // Verify sdiff_store + hybrid SearchEngine queries
    BinarySnapshot snap{};
    snap.module_name = "client.dll";
    snap.pe_digest.valid = true;
    snap.pe_digest.sha256_hex = "abcd1234";
    snap.schemas = schemas;

    FunctionRecord fn1{};
    fn1.id = 1;
    fn1.rva = 0x1040;
    fn1.size_bytes = 88;
    fn1.name = "sub_180001040";
    fn1.rare_constants = {0xEDB88320ULL};
    fn1.field_accesses = {{0x148, 4, false, false}, {0x160, 4, true, false}, {0x28, 8, false, true}};
    fn1.string_refs = {"entity health checksum"};
    const std::vector<std::string> no_imps;
    const std::vector<InsnToken> fn1_toks = {{1, 10, 1, 2, 0, 4}};
    fn1.idiom_tags = detect_algorithmic_idioms(fn1.rare_constants, no_imps, fn1.string_refs, fn1.field_accesses);
    fn1.pseudocode_text = "int crc = compute_table_crc(*(int*)(entity + 0x148));";
    fn1.sdr_bits = compute_function_sdr(fn1_toks, fn1.field_accesses, fn1.rare_constants, no_imps, fn1.string_refs);

    FunctionRecord fn2 = fn1;
    fn2.id = 2;
    fn2.rva = 0x1080;
    fn2.name = "VerifyEntityHealthChecksum";
    fn2.is_user_named = true;

    snap.functions = {fn1, fn2};
    SchemaScanner::attach_vtable_anchors(snap.schemas, snap.functions);
    SD_ASSERT(snap.functions[0].vtable_anchor.has_value());
    SD_ASSERT(snap.functions[0].vtable_anchor->class_name == "game::PlayerPawn");

    const auto tmp_db = (std::filesystem::temp_directory_path() / "smartdiff_test_unit.sdiff").string();
    std::error_code ec;
    std::filesystem::remove(tmp_db, ec);

    {
        SdiffStore store;
        SD_ASSERT(store.open(tmp_db, false));
        SD_ASSERT(store.save_snapshot(snap));

        // 1. Semantic query ("crc32")
        const auto sem_hits = SearchEngine::query(store, "crc32");
        SD_ASSERT(!sem_hits.empty());

        // 2. Offset query ("offset:+0x148") -> returns BOTH C_BaseEntity::m_iHealth AND functions reading +0x148!
        const auto off_hits = SearchEngine::query(store, "offset:+0x148");
        SD_ASSERT(off_hits.size() >= 3);
        SD_ASSERT(off_hits[0].kind == SearchHitKind::SchemaFieldHit);
        SD_ASSERT(off_hits[0].title.find("C_BaseEntity::m_iHealth") != std::string::npos);

        // 3. Multi-offset layout query ("layout:+0x148,+0x160")
        const auto lay_hits = SearchEngine::query(store, "layout:+0x148,+0x160");
        SD_ASSERT(!lay_hits.empty() && lay_hits[0].score >= 0.99);

        // 4. Schema & RTTI queries
        const auto rtti_hits = SearchEngine::query(store, "rtti:PlayerPawn");
        SD_ASSERT(rtti_hits.size() == 1 && rtti_hits[0].title == "game::PlayerPawn");

        const auto fld_hits = SearchEngine::query(store, "field:m_vecOrigin");
        SD_ASSERT(fld_hits.size() == 1 && fld_hits[0].title.find("+0x160") != std::string::npos);

        // 5. Similar functions query
        const auto sim_hits = SearchEngine::find_similar_functions(snap, 1, 5);
        SD_ASSERT(!sim_hits.empty() && sim_hits[0].func_id == 2 && sim_hits[0].score > 0.95);
    }

    PeHeaderDigest probed{};
    SD_ASSERT(SdiffStore::probe_digest(tmp_db, &probed));
    SD_ASSERT(probed.sha256_hex == "abcd1234");
    std::filesystem::remove(tmp_db, ec);
}

SD_TEST(vmp_devirt_json_parser_and_formatter) {
    constexpr std::string_view sample_json = R"({
  "classified": 7,
  "unknown": 0,
  "stream_ops": 7,
  "rolling_key": "0x11111111",
  "complete_ret": true,
  "branch_points_probed": 2,
  "alt_paths_discovered": 1,
  "l4": "l4: fold-only 0x41ull",
  "cfg_pseudo_c": "uint64_t vm_cfg_140002000() {\nbb_0:\n  if (cond) goto bb_6;\n}",
  "ida_function": {
    "vmenter_va": "0x140002000",
    "vmenter_rva": "0x2000",
    "block_count": 2,
    "edge_count": 2,
    "complete_ret": true
  },
  "cfg_blocks": [
    {
      "block_id": 0,
      "entry_handler": "0x140002000",
      "entry_vip": "0x140002300",
      "op_count": 2,
      "ends_with_ret": false,
      "is_branch_point": true,
      "is_alt_path": false,
      "succ_blocks": [1, 6],
      "mnemonics": ["fetch", "calc_jmp"]
    },
    {
      "block_id": 6,
      "entry_handler": "0x1400023a0",
      "entry_vip": "0x140002300",
      "op_count": 1,
      "ends_with_ret": true,
      "is_branch_point": false,
      "is_alt_path": true,
      "succ_blocks": [],
      "mnemonics": ["vmexit"]
    }
  ],
  "cfg_edges": [
    {
      "from_block": 0,
      "to_block": 6,
      "from_handler": "0x140002120",
      "to_handler": "0x1400023a0",
      "kind": "branch_alt"
    },
    {
      "from_block": 6,
      "to_block": -1,
      "from_handler": "0x1400023a0",
      "to_handler": "0x0",
      "kind": "ret"
    }
  ],
  "ops": [
    { "i": 0, "op": "fetch", "handler": "0x140002000", "fetch_dec": "0x42" }
  ]
})";

    VmpDevirtReport rep{};
    SD_ASSERT(parse_vmp_devirt_json(sample_json, &rep));
    SD_ASSERT(rep.vmenter_va == 0x140002000ULL);
    SD_ASSERT(rep.vmenter_rva == 0x2000ULL);
    SD_ASSERT(rep.complete_ret);
    SD_ASSERT(rep.alt_paths_discovered == 1);
    SD_ASSERT(rep.blocks.size() == 2 && rep.blocks[1].is_alt_path && rep.blocks[1].ends_with_ret);
    SD_ASSERT(rep.edges.size() == 2 && rep.edges[0].kind == "branch_alt" && rep.edges[1].kind == "ret");
    SD_ASSERT(rep.cfg_pseudo_c.find("goto bb_6") != std::string::npos);

    const std::string cmt = format_vmp_ida_comment(rep);
    SD_ASSERT(cmt.find("complete_ret=true") != std::string::npos);
    SD_ASSERT(cmt.find("branch_alt") != std::string::npos);
}

SD_TEST(snapshot_v2_normalized_hash_roundtrip) {
    BinarySnapshot snap{};
    snap.module_name = "mutated_test.dll";
    FunctionRecord fn{};
    fn.id = 42;
    fn.rva = 0x3300;
    fn.size_bytes = 96;
    fn.insn_count = 14;
    fn.normalized_body_hash = 0xCAFEBABE12345678ULL;
    fn.name = "demut_Sample";
    snap.functions.push_back(fn);

    const auto blob = serialize_snapshot(snap);
    BinarySnapshot loaded{};
    SD_ASSERT(deserialize_snapshot(blob, &loaded));
    SD_ASSERT(loaded.schema_version >= 2);
    SD_ASSERT(loaded.functions.size() == 1);
    SD_ASSERT(loaded.functions[0].normalized_body_hash == 0xCAFEBABE12345678ULL);
}

SD_TEST(win32_arg_quoting_and_llm_verdict_and_config_roundtrip) {
    // Win32 argument quoting handles spaces, embedded quotes, and trailing backslashes safely
    SD_ASSERT(quote_win32_arg("simple.dll") == "simple.dll");
    SD_ASSERT(quote_win32_arg(R"(C:\My Samples\foo bar.dll)") == R"("C:\My Samples\foo bar.dll")");
    SD_ASSERT(quote_win32_arg(R"(C:\dir with space\)") == R"("C:\dir with space\\")");
    SD_ASSERT(quote_win32_arg(R"(a"b)") == R"("a\"b")");

    // LLM verdict parser rejects deceptive phrasing like "NOT the SAME"
    LlmDiffVerdict v1{};
    SD_ASSERT(!LlmAdvisor::parse_verdict_text("These functions are NOT the SAME.", &v1));
    SD_ASSERT(!v1.is_same_function);

    LlmDiffVerdict v2{};
    SD_ASSERT(LlmAdvisor::parse_verdict_text("VERDICT: SAME\nCONFIDENCE: 0.95", &v2));
    SD_ASSERT(v2.is_same_function && v2.confidence >= 0.85);

    LlmDiffVerdict v3{};
    SD_ASSERT(LlmAdvisor::parse_verdict_text("VERDICT: DIFFERENT\nCONFIDENCE: 0.90", &v3));
    SD_ASSERT(!v3.is_same_function);

    // Config JSON serialization round-trip preserves empty vmplift_exe_path & thresholds
    SmartDiffConfig cfg{};
    cfg.auto_apply_threshold = 0.88;
    cfg.review_threshold = 0.65;
    cfg.llm_enabled = true;
    cfg.llm_model = "claude-sonnet-4-5";
    const std::string json = cfg.to_json();
    SmartDiffConfig parsed{};
    SD_ASSERT(SmartDiffConfig::from_json(json, &parsed));
    SD_ASSERT(parsed.vmplift_exe_path.empty());
    SD_ASSERT(parsed.llm_enabled);
    SD_ASSERT(parsed.llm_model == "claude-sonnet-4-5");
}
