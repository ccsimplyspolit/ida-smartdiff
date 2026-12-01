#include "test_harness.hpp"

#include <smartdiff/core/cascade_matcher.hpp>
#include <smartdiff/core/fingerprint.hpp>

#include <chrono>
#include <iostream>

using namespace smartdiff;

namespace {

FunctionRecord make_fn(std::uint32_t id, std::uint64_t rva, std::string name, std::uint32_t sz) {
    FunctionRecord f{};
    f.id = id;
    f.rva = rva;
    f.name = std::move(name);
    f.is_user_named = is_meaningful_function_name(f.name);
    f.size_bytes = sz;
    f.insn_count = sz / 4U;
    f.bb_count = std::max(1U, sz / 24U);
    f.md_index = static_cast<double>(f.bb_count) * 0.7;
    return f;
}

} // namespace

SD_TEST(cascade_matcher_all_five_stages_and_thresholds) {
    BinarySnapshot old_s{}, new_s{};
    const std::vector<std::uint64_t> no_consts;
    const std::vector<std::string> no_strs;

    // 1. Stage 0: RTTI VTable Slot Anchor
    const std::vector<InsnToken> t1 = {{1, 10, 1, 2, 0, 4}};
    auto f1_old = make_fn(1, 0x1000, "CPlayer::UpdatePhysics", 120);
    f1_old.vtable_anchor = VtableSlotAnchor{"CPlayer", 0, 3};
    f1_old.field_accesses = {{0x10, 4, false, false}, {0x14, 4, true, false}};
    f1_old.sdr_bits = compute_function_sdr(t1, f1_old.field_accesses, no_consts, no_strs, no_strs);

    auto f1_new = make_fn(101, 0x2400, "sub_180002400", 124);
    f1_new.vtable_anchor = VtableSlotAnchor{"CPlayer", 0, 3};
    f1_new.field_accesses = {{0x10, 4, false, false}, {0x14, 4, true, false}};
    f1_new.sdr_bits = compute_function_sdr(t1, f1_new.field_accesses, no_consts, no_strs, no_strs);

    // 2. Stage 1: Exact Reloc-Masked Hash
    auto f2_old = make_fn(2, 0x1200, "NetChannel_SendPacket", 96);
    f2_old.reloc_masked_hash = {0xAABBCCDDEEFF0011ULL, 0x2233445566778899ULL};
    f2_old.callees.push_back({0x24, 4});

    auto f2_new = make_fn(102, 0x2800, "sub_180002800", 96);
    f2_new.reloc_masked_hash = {0xAABBCCDDEEFF0011ULL, 0x2233445566778899ULL};
    f2_new.callees.push_back({0x24, 104});

    // 3. Stage 2: CFG WL-2 + Shape Hash
    const std::vector<InsnToken> t3 = {{2, 22, 1, 1, 0, 4}};
    const std::vector<FieldAccessSig> fa3 = {{0x34, 4, false, false}};
    auto f3_old = make_fn(3, 0x1400, "AudioDsp_ProcessFrame", 180);
    f3_old.cfg_wl2_hash = 0xDEADBEEFCAFEBABEULL;
    f3_old.shape_hash = 0x123456789ABCDEF0ULL;
    f3_old.rare_constants = {0x40030001ULL};
    f3_old.sdr_bits = compute_function_sdr(t3, fa3, f3_old.rare_constants, no_strs, no_strs);

    auto f3_new = make_fn(103, 0x2B00, "sub_180002B00", 180);
    f3_new.cfg_wl2_hash = 0xDEADBEEFCAFEBABEULL;
    f3_new.shape_hash = 0x123456789ABCDEF0ULL;
    f3_new.rare_constants = {0x40030001ULL};
    f3_new.sdr_bits = f3_old.sdr_bits;

    // 4. Stage 3: Callgraph Propagation
    const std::vector<InsnToken> t4_o = {{3, 31, 1, 2, 0, 4}, {4, 12, 2, 1, 0, 4}};
    const std::vector<InsnToken> t4_n = {{3, 31, 1, 2, 0, 4}, {5, 19, 1, 1, 0, 4}};
    auto f4_old = make_fn(4, 0x1600, "BitWriter_FlushBits", 68);
    f4_old.field_accesses = {{0x08, 8, false, false}, {0x10, 4, true, false}};
    f4_old.rare_constants = {0x1F1F1F1FULL};
    f4_old.sdr_bits = compute_function_sdr(t4_o, f4_old.field_accesses, f4_old.rare_constants, no_strs, no_strs);

    auto f4_new = make_fn(104, 0x2F00, "sub_180002F00", 76);
    f4_new.field_accesses = {{0x08, 8, false, false}, {0x10, 4, true, false}};
    f4_new.rare_constants = {0x1F1F1F1FULL};
    f4_new.sdr_bits = compute_function_sdr(t4_n, f4_new.field_accesses, f4_new.rare_constants, no_strs, no_strs);

    // 5. Stage 4 Borderline Review (0.70 .. 0.89): Struct grew by +8 bytes and extra BB added!
    const std::vector<InsnToken> t5_o = {{1, 5, 1, 2, 0, 4}, {2, 9, 1, 3, 0, 8}, {3, 14, 1, 1, 0, 4}};
    const std::vector<InsnToken> t5_n = {{1, 5, 1, 2, 0, 4}, {2, 9, 1, 3, 0, 8}, {6, 44, 2, 2, 0, 4}};
    auto f5_old = make_fn(5, 0x1800, "Inventory_ValidateSlot", 140);
    f5_old.bb_count = 6;
    f5_old.field_accesses = {{0x20, 4, false, false}, {0x28, 8, false, false}, {0x30, 4, true, false}};
    f5_old.rare_constants = {0xEDB88320ULL, 0x778899AAULL};
    f5_old.import_calls = {"AcquireSRWLockShared", "ReleaseSRWLockShared"};
    f5_old.sdr_bits = compute_function_sdr(t5_o, f5_old.field_accesses, f5_old.rare_constants, f5_old.import_calls, no_strs);

    auto f5_new = make_fn(105, 0x3300, "sub_180003300", 168);
    f5_new.bb_count = 10;
    f5_new.field_accesses = {{0x28, 4, false, false}, {0x30, 8, false, false}, {0x38, 4, true, false}, {0x60, 4, true, false}};
    f5_new.rare_constants = {0xEDB88320ULL};
    f5_new.import_calls = {"AcquireSRWLockShared", "ReleaseSRWLockShared"};
    f5_new.sdr_bits = compute_function_sdr(t5_n, f5_new.field_accesses, f5_new.rare_constants, f5_new.import_calls, no_strs);

    old_s.functions = {f1_old, f2_old, f3_old, f4_old, f5_old};
    new_s.functions = {f1_new, f2_new, f3_new, f4_new, f5_new};

    SmartDiffConfig cfg{};
    cfg.auto_apply_threshold = 0.90;
    cfg.review_threshold = 0.70;
    CascadeMatcher matcher(cfg);

    const auto rep = matcher.run(old_s, new_s);
    SD_ASSERT(rep.unmatched_old_ids.empty());
    SD_ASSERT(rep.unmatched_new_ids.empty());
    SD_ASSERT(rep.auto_apply.size() == 4);
    SD_ASSERT(rep.needs_review.size() == 1);
    SD_ASSERT(rep.needs_review[0].old_name == "Inventory_ValidateSlot");
    SD_ASSERT(rep.needs_review[0].new_func_id == 105);
}

SD_TEST(cascade_matcher_throughput_5000_functions) {
    constexpr std::uint32_t kCount = 5000;
    BinarySnapshot old_s{}, new_s{};
    old_s.functions.reserve(kCount);
    new_s.functions.reserve(kCount);
    const std::vector<std::string> no_strs;

    for (std::uint32_t i = 0; i < kCount; ++i) {
        auto fo = make_fn(i + 1, 0x1000ULL + i * 0x80ULL, "Func_" + std::to_string(i), 64 + (i % 96));
        auto fn = make_fn(10000 + i + 1, 0x5000ULL + i * 0x80ULL, "sub_" + std::to_string(i), 64 + (i % 96));

        if (i < 4200) {
            fo.reloc_masked_hash = {0x90000000ULL + i, 0x50000000ULL ^ (i * 1315423911ULL)};
            fn.reloc_masked_hash = fo.reloc_masked_hash;
        } else {
            fo.field_accesses = {{static_cast<std::uint32_t>((i % 32) * 8), 4, false, false},
                                 {static_cast<std::uint32_t>(0x100 + (i % 64) * 4), 8, true, false}};
            fn.field_accesses = fo.field_accesses;
            fo.rare_constants = {0xABCDEF00ULL + i * 2654435761ULL};
            fn.rare_constants = fo.rare_constants;
            const std::vector<InsnToken> toks = {{static_cast<std::uint16_t>(i % 17), static_cast<std::uint16_t>(i % 251), 1, 2, 0, 4}};
            fo.sdr_bits = compute_function_sdr(toks, fo.field_accesses, fo.rare_constants, no_strs, no_strs);
            fn.sdr_bits = fo.sdr_bits;
        }
        old_s.functions.push_back(std::move(fo));
        new_s.functions.push_back(std::move(fn));
    }

    CascadeMatcher matcher{};
    const auto rep = matcher.run(old_s, new_s);
    std::cout << "    [Bench] 5,000 functions diffed in " << rep.elapsed_ms << " ms "
              << "(auto=" << rep.auto_apply.size() << ", review=" << rep.needs_review.size() << ")\n";
    SD_ASSERT(rep.elapsed_ms < 2500.0);
    SD_ASSERT(rep.auto_apply.size() + rep.needs_review.size() >= 4900);
}

SD_TEST(anonymous_obfuscated_rtti_vtable_matching) {
    BinarySnapshot old_s{}, new_s{};
    const std::vector<std::uint64_t> no_consts;
    const std::vector<std::string> no_strs;

    auto make_slot = [&](std::uint32_t id, std::uint64_t rva, std::string name, std::uint32_t seed_off) {
        auto f = make_fn(id, rva, std::move(name), 96 + (seed_off % 32));
        f.field_accesses = {{0x10 + seed_off, 4, false, false}, {0x24 + seed_off, 8, true, false}};
        f.rare_constants = {0xDEAD0000ULL + seed_off * 0x111ULL};
        const std::vector<InsnToken> toks = {{1, static_cast<std::uint16_t>(10 + seed_off), 1, 2, 0, 4}};
        f.sdr_bits = compute_function_sdr(toks, f.field_accesses, f.rare_constants, no_strs, no_strs);
        return f;
    };

    // Obfuscated/randomized RTTI class names across builds with identical 3-slot vtable shapes, plus a decoy 3-slot vtable
    old_s.functions.push_back(make_slot(1, 0x1000, "NetSession_Tick", 0x08));
    old_s.functions.push_back(make_slot(2, 0x1100, "NetSession_Send", 0x18));
    old_s.functions.push_back(make_slot(3, 0x1200, "NetSession_Close", 0x28));
    old_s.functions.push_back(make_slot(4, 0x1300, "AudioMixer_Init", 0x80));
    old_s.functions.push_back(make_slot(5, 0x1400, "AudioMixer_Mix", 0x90));
    old_s.functions.push_back(make_slot(6, 0x1500, "AudioMixer_Stop", 0xA0));

    new_s.functions.push_back(make_slot(201, 0x4000, "sub_180004000", 0x08));
    new_s.functions.push_back(make_slot(202, 0x4100, "sub_180004100", 0x18));
    new_s.functions.push_back(make_slot(203, 0x4200, "sub_180004200", 0x28));
    new_s.functions.push_back(make_slot(204, 0x4300, "sub_180004300", 0x80));
    new_s.functions.push_back(make_slot(205, 0x4400, "sub_180004400", 0x90));
    new_s.functions.push_back(make_slot(206, 0x4500, "sub_180004500", 0xA0));

    SchemaClass old_net{};
    old_net.kind = SchemaKind::MsvcRtti;
    old_net.class_name = "X9kL2pQ7mR1zA";
    old_net.base_classes = {"BaseInterface"};
    old_net.vtable_rva = 0x8000;
    old_net.vtable_method_rvas = {0x1000, 0x1100, 0x1200};

    SchemaClass new_net{};
    new_net.kind = SchemaKind::MsvcRtti;
    new_net.class_name = "B4vN8wC2yT6jK";
    new_net.base_classes = {"ObfBase_91"};
    new_net.vtable_rva = 0x9000;
    new_net.vtable_method_rvas = {0x4000, 0x4100, 0x4200};

    SchemaClass old_audio{};
    old_audio.kind = SchemaKind::MsvcRtti;
    old_audio.class_name = "Q1wE2rT3yU4iO";
    old_audio.base_classes = {"AudioBase"};
    old_audio.vtable_rva = 0x8100;
    old_audio.vtable_method_rvas = {0x1300, 0x1400, 0x1500};

    SchemaClass new_audio{};
    new_audio.kind = SchemaKind::MsvcRtti;
    new_audio.class_name = "Z9xC8vB7nM6lK";
    new_audio.base_classes = {"ObfBase_44"};
    new_audio.vtable_rva = 0x9100;
    new_audio.vtable_method_rvas = {0x4300, 0x4400, 0x4500};

    old_s.schemas = {old_net, old_audio};
    new_s.schemas = {new_net, new_audio};

    CascadeMatcher matcher{};
    const auto rep = matcher.run(old_s, new_s);
    SD_ASSERT(rep.stage_counts[static_cast<std::size_t>(MatchStage::DomainAnchor)] == 6);
    SD_ASSERT(rep.auto_apply.size() == 6);
}

SD_TEST(mutated_function_normalized_matching_stage0e) {
    // Same core instruction sequence, but the new build has injected zero-operand flag/nop noise,
    // double unary involution pairs (`not x; not x`), different byte widths (REX), and split CFG.
    const std::vector<InsnToken> core = {
        {1, 10, 1, 2, 0, 3},
        {2, 20, 1, 5, 0, 4},
        {3, 30, 1, 4, 0, 4},
        {4, 40, 1, 1, 0, 3},
        {5, 50, 4, 1, 0, 4},
        {6, 60, 1, 5, 0, 3},
    };
    const std::vector<InsnToken> mutated = {
        {0, 1,  0, 0, 0, 1}, // clc / flag noise
        {1, 10, 1, 2, 0, 4}, // width changed (REX)
        {7, 77, 1, 0, 0, 3}, // not reg
        {7, 77, 1, 0, 0, 3}, // not reg (cancels)
        {0, 2,  0, 0, 0, 1}, // stc / nop noise
        {2, 20, 1, 5, 0, 6},
        {3, 30, 1, 4, 0, 5},
        {8, 88, 1, 0, 0, 3}, // neg reg
        {8, 88, 1, 0, 0, 3}, // neg reg (cancels)
        {4, 40, 1, 1, 0, 4},
        {5, 50, 4, 1, 0, 5},
        {6, 60, 1, 5, 0, 4},
    };

    const auto h_old = compute_normalized_mutation_hash(core);
    const auto h_new = compute_normalized_mutation_hash(mutated);
    SD_ASSERT(h_old != 0 && h_old == h_new);

    BinarySnapshot old_s{}, new_s{};
    FunctionRecord ofn{};
    ofn.id = 1;
    ofn.rva = 0x2000;
    ofn.size_bytes = 64;
    ofn.insn_count = static_cast<std::uint32_t>(core.size());
    ofn.bb_count = 2;
    ofn.shape_hash = compute_insn_shape_hash(core);
    ofn.cfg_wl2_hash = 0x1111ULL;
    ofn.normalized_body_hash = h_old;
    ofn.rare_constants = {0x9E3779B9ULL};
    ofn.field_accesses = {{0x148, 4, false, false}};
    ofn.name = "demut_ComputeScore";
    ofn.is_user_named = true;

    FunctionRecord nfn{};
    nfn.id = 10;
    nfn.rva = 0x9000;
    nfn.size_bytes = 180;
    nfn.insn_count = static_cast<std::uint32_t>(mutated.size());
    nfn.bb_count = 9; // heavily split basic blocks
    nfn.shape_hash = compute_insn_shape_hash(mutated);
    nfn.cfg_wl2_hash = 0x9999ULL; // completely different CFG
    nfn.normalized_body_hash = h_new;
    nfn.rare_constants = {0x9E3779B9ULL};
    nfn.field_accesses = {{0x148, 4, false, false}};
    nfn.name = "sub_140009000";

    old_s.functions = {ofn};
    new_s.functions = {nfn};

    CascadeMatcher matcher{};
    const auto rep = matcher.run(old_s, new_s);
    SD_ASSERT(rep.auto_apply.size() == 1);
    SD_ASSERT(rep.auto_apply[0].old_func_id == 1 && rep.auto_apply[0].new_func_id == 10);
    SD_ASSERT(rep.auto_apply[0].reason.find("Stage 0e") != std::string::npos);
}
