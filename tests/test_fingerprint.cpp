#include "test_harness.hpp"

#include <smartdiff/core/config.hpp>
#include <smartdiff/core/fingerprint.hpp>
#include <smartdiff/ida/hexrays_abi.hpp>

#include <cstring>
#include <vector>

using namespace smartdiff;

SD_TEST(hexrays_abi_93_94_95_bridge) {
    const auto v93 = hexrays_abi::parse_kernel_version("9.3.260421");
    SD_ASSERT(v93.has_value() && v93->major == 9 && v93->minor == 3);
    SD_ASSERT(!hexrays_abi::is_95_or_later(v93));
    SD_ASSERT(hexrays_abi::handshake_probe_order(v93)[0] == hexrays_abi::kMagicPre95);

    const auto v95 = hexrays_abi::parse_kernel_version("9.5.0");
    SD_ASSERT(v95.has_value() && hexrays_abi::is_95_or_later(v95));
    SD_ASSERT(hexrays_abi::handshake_probe_order(v95)[0] == hexrays_abi::kMagic95);

    const auto layout95 = hexrays_abi::layout_for_accepted_magic(hexrays_abi::kMagic95, v95);
    SD_ASSERT(layout95 == hexrays_abi::DecompilerLayout::V95);

    // In IDA 9.5, EXFL_BITFIELD (0x0400) makes cexpr_t::m store BIT offset (e.g., 0x40 * 8 = 0x200 bits)
    SD_ASSERT(hexrays_abi::normalize_member_byte_offset(0x200ULL, hexrays_abi::kExflBitfield95, layout95) == 0x40ULL);
    SD_ASSERT(hexrays_abi::normalize_member_byte_offset(0x40ULL, 0U, layout95) == 0x40ULL);
    SD_ASSERT(hexrays_abi::normalize_member_byte_offset(0x200ULL, hexrays_abi::kExflBitfield95,
                                                        hexrays_abi::DecompilerLayout::Pre95) == 0x200ULL);
}

SD_TEST(rfc_md5_sha256_and_pe_header_digest) {
    const std::string abc = "abc";
    const std::span<const std::uint8_t> sp(reinterpret_cast<const std::uint8_t*>(abc.data()), abc.size());

    SD_ASSERT(compute_md5_hex(sp) == "900150983cd24fb0d6963f7d28e17f72");
    SD_ASSERT(compute_sha256_hex(sp) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // Minimal synthetic PE32+ (64-bit) header buffer
    std::vector<std::uint8_t> pe(0x200, 0);
    pe[0] = 'M'; pe[1] = 'Z';
    const std::uint32_t lfanew = 0x80;
    std::memcpy(pe.data() + 0x3C, &lfanew, 4);
    pe[0x80] = 'P'; pe[0x81] = 'E';
    const std::uint32_t ts = 0x6746F00DU;
    std::memcpy(pe.data() + 0x80 + 8, &ts, 4);
    const std::uint16_t magic64 = 0x20BU;
    std::memcpy(pe.data() + 0x80 + 24, &magic64, 2);
    const std::uint64_t img_base = 0x180000000ULL;
    std::memcpy(pe.data() + 0x80 + 24 + 24, &img_base, 8);
    const std::uint32_t img_sz = 0x45000U;
    std::memcpy(pe.data() + 0x80 + 24 + 56, &img_sz, 4);

    const auto digest = parse_pe_buffer_digest(pe);
    SD_ASSERT(digest.valid && digest.is_pe && digest.is_64bit);
    SD_ASSERT(digest.pe_timestamp == 0x6746F00DU);
    SD_ASSERT(digest.image_base == 0x180000000ULL);
    SD_ASSERT(digest.size_of_image == 0x45000U);
    SD_ASSERT(digest.md5_hex.size() == 32 && digest.sha256_hex.size() == 64);
}

SD_TEST(reloc_masked_pic_hash_invariance) {
    // push rbx; sub rsp, 20h; lea rcx, [rip+disp32]; call rel32; add rsp, 20h; pop rbx; ret
    std::vector<std::uint8_t> fn_build_1 = {
        0x53,
        0x48, 0x83, 0xEC, 0x20,
        0x48, 0x8D, 0x0D, 0x10, 0x40, 0x02, 0x00, // lea rcx, [rip + 0x24010]
        0xE8, 0x77, 0x12, 0x00, 0x00,             // call +0x1277
        0x48, 0x83, 0xC4, 0x20,
        0x5B,
        0xC3
    };
    std::vector<std::uint8_t> fn_build_2 = {
        0x53,
        0x48, 0x83, 0xEC, 0x20,
        0x48, 0x8D, 0x0D, 0x98, 0xFA, 0x05, 0x00, // lea rcx, [rip + 0x5FA98] (shifted .rdata!)
        0xE8, 0xB0, 0x99, 0x01, 0x00,             // call +0x199B0 (shifted callee!)
        0x48, 0x83, 0xC4, 0x20,
        0x5B,
        0xC3
    };

    const auto m1 = build_x64_reloc_mask(fn_build_1, 0x180000000ULL, 0x100000ULL);
    const auto m2 = build_x64_reloc_mask(fn_build_2, 0x180000000ULL, 0x100000ULL);
    const auto h1 = compute_reloc_masked_hash(fn_build_1, m1);
    const auto h2 = compute_reloc_masked_hash(fn_build_2, m2);
    SD_ASSERT(h1 == h2);

    // Changing actual frame size (0x20 -> 0x30) MUST alter the hash
    fn_build_2[4] = 0x30;
    const auto h3 = compute_reloc_masked_hash(fn_build_2, build_x64_reloc_mask(fn_build_2));
    SD_ASSERT(h1 != h3);
}

SD_TEST(cfg_wl2_and_sdr_and_snapshot_roundtrip) {
    std::vector<BasicBlockSummary> bbs = {
        {0, 16, 4, 1, 0x111},
        {16, 20, 5, 2, 0x222},
        {36, 12, 3, 2, 0x333},
        {48, 8,  2, 3, 0x444},
    };
    std::vector<std::pair<std::uint32_t, std::uint32_t>> edges = {
        {0, 1}, {0, 2}, {1, 3}, {2, 3}
    };
    const auto wl_a = compute_cfg_wl2_hash(bbs, edges);
    const double md_a = compute_md_index(bbs, edges);
    SD_ASSERT(wl_a != 0 && md_a > 0.5);

    std::vector<InsnToken> toks_a = {{1, 10, 1, 2, 0, 4}, {2, 25, 1, 4, 0, 8}, {3, 40, 1, 1, 0, 4}};
    std::vector<FieldAccessSig> fa_a = {{0x18, 4, false, false}, {0x40, 8, true, false}};
    std::vector<std::uint64_t> consts_a = {0xEDB88320ULL};
    std::vector<std::string> imps_a = {"CryptAcquireContextW"};
    std::vector<std::string> strs_a = {"init_crc"};
    std::vector<std::string> strs_empty;
    const auto sdr_a = compute_function_sdr(toks_a, fa_a, consts_a, imps_a, strs_a);
    const auto sdr_b = compute_function_sdr(toks_a, fa_a, consts_a, imps_a, strs_empty);
    SD_ASSERT(sdr_jaccard_similarity(sdr_a, sdr_b) > 0.75);

    BinarySnapshot snap{};
    snap.module_name = "engine.dll";
    snap.pe_digest.valid = true;
    snap.pe_digest.md5_hex = "900150983cd24fb0d6963f7d28e17f72";
    snap.types.push_back(TypeRecord{1, "Vec3", "struct Vec3 { float x; float y; float z; };", {}});
    FunctionRecord fn{};
    fn.id = 1;
    fn.rva = 0x1000;
    fn.size_bytes = 64;
    fn.name = "Engine_InitCrc";
    fn.is_user_named = true;
    fn.sdr_bits = sdr_a;
    fn.field_accesses = fa_a;
    fn.lvars.push_back(PortableLvar{LvarLocationKind::Stack, 0, -0x18, 0x10, "crc_acc", "uint32_t"});
    snap.functions.push_back(fn);

    const auto bytes = serialize_snapshot(snap);
    BinarySnapshot loaded{};
    SD_ASSERT(deserialize_snapshot(bytes, &loaded));
    SD_ASSERT(loaded.module_name == "engine.dll");
    SD_ASSERT(loaded.types.size() == 1 && loaded.types[0].name == "Vec3");
    SD_ASSERT(loaded.functions.size() == 1 && loaded.functions[0].name == "Engine_InitCrc");
    SD_ASSERT(loaded.functions[0].lvars.size() == 1 && loaded.functions[0].lvars[0].name == "crc_acc");

    SmartDiffConfig cfg{};
    cfg.auto_apply_threshold = 0.91;
    cfg.review_threshold = 0.68;
    SmartDiffConfig parsed{};
    SD_ASSERT(SmartDiffConfig::from_json(cfg.to_json(), &parsed));
    SD_ASSERT_NEAR(parsed.auto_apply_threshold, 0.91, 1e-4);
    SD_ASSERT_NEAR(parsed.review_threshold, 0.68, 1e-4);
}
