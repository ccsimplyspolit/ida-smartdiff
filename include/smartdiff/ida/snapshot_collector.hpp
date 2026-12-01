#pragma once

#include <smartdiff/core/model.hpp>

#include <string_view>

namespace smartdiff::ida_glue {

struct CollectOptions {
    bool collect_decompiler_lvars{true};
    bool decompile_user_named_functions{false};
    bool scan_rtti_and_schemas{true};
};

// Must be called on IDA's main thread. Captures an immutable BinarySnapshot
// of the currently open IDB in ~150-300 ms without mutating database state.
[[nodiscard]] BinarySnapshot collect_current_idb_snapshot(const CollectOptions& opts = {});

// Read input file MD5 stored inside the currently open IDB (lowercase 32-char hex)
[[nodiscard]] std::string current_idb_input_md5();

// Read input binary path and current .i64 database path
[[nodiscard]] std::string current_idb_input_path();
[[nodiscard]] std::string current_idb_database_path();

} // namespace smartdiff::ida_glue
