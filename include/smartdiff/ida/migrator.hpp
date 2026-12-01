#pragma once

#include <smartdiff/core/config.hpp>
#include <smartdiff/core/model.hpp>

#include <span>
#include <string>

namespace smartdiff::ida_glue {

struct MigrationSummary {
    bool        undo_point_created{false};
    std::size_t types_imported{0};
    std::size_t names_applied{0};
    std::size_t prototypes_applied{0};
    std::size_t comments_applied{0};
    std::size_t lvars_applied{0};
    std::size_t globals_applied{0};
    std::size_t bookmarks_applied{0};
};

class Migrator {
public:
    // Apply topologically sorted types + all matches in `matches` onto the active IDB
    // inside a single named IDA Undo restore point.
    [[nodiscard]] static MigrationSummary apply_matches(
        const BinarySnapshot& old_snap,
        const BinarySnapshot& new_snap,
        std::span<const FunctionMatch> matches,
        const SmartDiffConfig& config,
        std::string_view undo_label = "SmartDiff: Auto-Migrate");

    // Import selected SchemaClass definitions into IDA Local Types
    [[nodiscard]] static std::size_t import_schemas_to_local_types(
        std::span<const SchemaClass> schemas);
};

} // namespace smartdiff::ida_glue
