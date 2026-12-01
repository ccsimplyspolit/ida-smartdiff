#include <smartdiff/core/cascade_matcher.hpp>
#include <smartdiff/core/config.hpp>
#include <smartdiff/core/sdiff_store.hpp>
#include <smartdiff/core/search_engine.hpp>
#include <smartdiff/core/vmp_report.hpp>
#include <smartdiff/ida/migrator.hpp>
#include <smartdiff/ida/snapshot_collector.hpp>
#include <smartdiff/ida/vmp_bridge.hpp>

#include <pro.h>
#include <ida.hpp>
#include <auto.hpp>
#include <idalib.hpp>
#include <loader.hpp>

#include <filesystem>
#include <format>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

using namespace smartdiff;

namespace {

void print_usage() {
    std::cout <<
        "SmartDiff Headless CLI (powered by IDA 9.x idalib)\n"
        "Usage:\n"
        "  smartdiff_cli export <binary_or_i64> [-o <out.sdiff>]\n"
        "  smartdiff_cli migrate <donor.sdiff|donor.i64> <new_binary_path> [--threshold <0.90>]\n"
        "  smartdiff_cli diff <old.sdiff> <new.sdiff> [--json <report.json>]\n"
        "  smartdiff_cli search <db.sdiff> <query>\n"
        "  smartdiff_cli import-devirt <binary_or_i64> <devirt.json> [--ea 0xVA]\n";
}

bool parse_double_arg(const char* text, double* out) {
    if (!text || !out) return false;
    try {
        std::size_t idx = 0;
        const std::string s(text);
        const double v = std::stod(s, &idx);
        if (idx != s.size()) return false;
        *out = v;
        return true;
    } catch (...) {
        return false;
    }
}

bool parse_u64_arg(const char* text, std::uint64_t* out) {
    if (!text || !out) return false;
    try {
        std::size_t idx = 0;
        const std::string s(text);
        const auto v = std::stoull(s, &idx, 0);
        if (idx != s.size()) return false;
        *out = static_cast<std::uint64_t>(v);
        return true;
    } catch (...) {
        return false;
    }
}

bool load_or_export_snapshot(const std::string& path, BinarySnapshot* out) {
    if (path.ends_with(".sdiff")) {
        SdiffStore st;
        return st.open(path, true) && st.load_snapshot(out);
    }
    if (open_database(path.c_str(), true) != 0) {
        std::cerr << "[smartdiff_cli] open_database failed for: " << path << "\n";
        return false;
    }
    auto_wait();
    *out = ida_glue::collect_current_idb_snapshot();
    close_database(false);
    return true;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        print_usage();
        return 1;
    }

    const std::string cmd = argv[1];

    // Pure `.sdiff` operations do NOT even need to spin up `init_library()`!
    if (cmd == "search") {
        if (argc < 4) { print_usage(); return 1; }
        SdiffStore store;
        if (!store.open(argv[2], true)) {
            std::cerr << "[smartdiff_cli] Cannot open .sdiff: " << argv[2] << "\n";
            return 1;
        }
        const auto hits = SearchEngine::query(store, argv[3], 50);
        std::cout << "[smartdiff_cli] Found " << hits.size() << " hits for '" << argv[3] << "':\n";
        for (const auto& h : hits) {
            std::cout << std::format("  [{:.0f}%] RVA=0x{:X} | {} | {}\n",
                                     h.score * 100.0, h.rva, h.title, h.subtitle);
        }
        return 0;
    }

    if (cmd == "diff" && std::string(argv[2]).ends_with(".sdiff") &&
        argc >= 4 && std::string(argv[3]).ends_with(".sdiff")) {
        std::string json_out_path;
        for (int i = 4; i + 1 < argc; ++i) {
            if (std::string(argv[i]) == "--json") json_out_path = argv[i + 1];
        }
        BinarySnapshot old_s{}, new_s{};
        if (!load_or_export_snapshot(argv[2], &old_s) || !load_or_export_snapshot(argv[3], &new_s)) {
            std::cerr << "[smartdiff_cli] Failed loading .sdiff snapshots.\n";
            return 1;
        }
        CascadeMatcher matcher(SmartDiffConfig::load_or_default());
        const auto rep = matcher.run(old_s, new_s);
        if (!json_out_path.empty()) {
            std::ofstream ofs(json_out_path, std::ios::binary | std::ios::trunc);
            if (!ofs) {
                std::cerr << "[smartdiff_cli] Cannot write JSON report: " << json_out_path << "\n";
                return 1;
            }
            ofs << std::format(
                "{{\"elapsed_ms\":{:.3f},\"auto_apply\":{},\"needs_review\":{},\"unmatched_old\":{},\"unmatched_new\":{}}}\n",
                rep.elapsed_ms, rep.auto_apply.size(), rep.needs_review.size(),
                rep.unmatched_old_ids.size(), rep.unmatched_new_ids.size());
        }
        std::cout << std::format(
            "[smartdiff_cli] Diff completed in {:.2f} ms | Auto-Apply: {} | Review: {} | Unmatched Old: {}\n",
            rep.elapsed_ms, rep.auto_apply.size(), rep.needs_review.size(), rep.unmatched_old_ids.size());
        return 0;
    }

    // Initialize headless IDA 9.x `idalib` engine
    if (init_library() != 0) {
        std::cerr << "[smartdiff_cli] init_library() failed (ensure IDA 9.x is installed & licensed).\n";
        return 1;
    }
    enable_console_messages(false);

    if (cmd == "export") {
        const std::string in_path = argv[2];
        std::string out_sdiff = SdiffStore::sidecar_path_for(in_path);
        for (int i = 3; i + 1 < argc; ++i) {
            if (std::string(argv[i]) == "-o") out_sdiff = argv[i + 1];
        }

        if (open_database(in_path.c_str(), true) != 0) {
            std::cerr << "[smartdiff_cli] Failed to open: " << in_path << "\n";
            return 1;
        }
        auto_wait();
        const BinarySnapshot snap = ida_glue::collect_current_idb_snapshot();
        close_database(false);

        SdiffStore store;
        if (!store.open(out_sdiff, false) || !store.save_snapshot(snap)) {
            std::cerr << "[smartdiff_cli] Failed writing sidecar: " << out_sdiff << "\n";
            return 1;
        }
        std::cout << std::format("[smartdiff_cli] Exported {} functions & {} schemas -> {}\n",
                                 snap.functions.size(), snap.schemas.size(), out_sdiff);
        return 0;
    }

    if (cmd == "migrate") {
        if (argc < 4) { print_usage(); return 1; }
        const std::string donor_arg = argv[2];
        const std::string new_bin   = argv[3];
        SmartDiffConfig cfg = SmartDiffConfig::load_or_default();

        for (int i = 4; i + 1 < argc; ++i) {
            if (std::string(argv[i]) == "--threshold") {
                double th = 0.0;
                if (!parse_double_arg(argv[i + 1], &th) || th < 0.0 || th > 1.0) {
                    std::cerr << "[smartdiff_cli] Invalid --threshold value (expected 0.0..1.0): " << argv[i + 1] << "\n";
                    return 1;
                }
                cfg.auto_apply_threshold = th;
            }
        }

        BinarySnapshot donor_snap{};
        if (!load_or_export_snapshot(donor_arg, &donor_snap)) {
            return 1;
        }

        if (open_database(new_bin.c_str(), true) != 0) {
            std::cerr << "[smartdiff_cli] Failed opening target binary: " << new_bin << "\n";
            return 1;
        }
        auto_wait();

        const BinarySnapshot new_snap = ida_glue::collect_current_idb_snapshot();
        CascadeMatcher matcher(cfg);
        const DiffReport rep = matcher.run(donor_snap, new_snap);
        const auto mig = ida_glue::Migrator::apply_matches(donor_snap, new_snap, rep.auto_apply, cfg);

        // Save updated `.sdiff` index alongside the newly migrated `.i64`
        const BinarySnapshot final_snap = ida_glue::collect_current_idb_snapshot();
        {
            SdiffStore st;
            if (st.open(SdiffStore::sidecar_path_for(new_bin), false)) {
                (void)st.save_snapshot(final_snap);
            }
        }
        close_database(true);

        std::cout << std::format(
            "[smartdiff_cli] Migrated in {:.2f} ms | Auto={} (names={}, protos={}, types={}, cmts={}, lvars={}) | Review={}\n",
            rep.elapsed_ms, rep.auto_apply.size(), mig.names_applied, mig.prototypes_applied,
            mig.types_imported, mig.comments_applied, mig.lvars_applied, rep.needs_review.size());
        return 0;
    }

    if (cmd == "import-devirt") {
        if (argc < 4) { print_usage(); return 1; }
        const std::string target_db = argv[2];
        const std::string devirt_json = argv[3];
        ea_t override_ea = BADADDR;
        for (int i = 4; i + 1 < argc; ++i) {
            if (std::string(argv[i]) == "--ea") {
                std::uint64_t ea_val = 0;
                if (!parse_u64_arg(argv[i + 1], &ea_val)) {
                    std::cerr << "[smartdiff_cli] Invalid --ea address: " << argv[i + 1] << "\n";
                    return 1;
                }
                override_ea = static_cast<ea_t>(ea_val);
            }
        }
        if (open_database(target_db.c_str(), true) != 0) {
            std::cerr << "[smartdiff_cli] Failed opening database: " << target_db << "\n";
            return 1;
        }
        auto_wait();
        const auto sum = ida_glue::VmpBridge::import_devirt_file(devirt_json, override_ea, false);
        close_database(sum.ok);
        if (!sum.ok) {
            std::cerr << "[smartdiff_cli] import-devirt error: " << sum.message << "\n";
            return 1;
        }
        std::cout << "[smartdiff_cli] " << sum.message << "\n";
        return 0;
    }

    print_usage();
    return 1;
}
