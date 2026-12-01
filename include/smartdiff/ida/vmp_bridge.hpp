#pragma once

#include <smartdiff/core/config.hpp>
#include <smartdiff/core/vmp_report.hpp>

#include <pro.h>

#include <cstddef>
#include <string>
#include <string_view>

namespace smartdiff::ida_glue {

struct VmpImportSummary {
    bool        ok{false};
    ea_t        target_ea{BADADDR};
    std::size_t blocks_imported{0};
    std::size_t edges_imported{0};
    std::string message;
};

class VmpBridge {
public:
    static bool install_hexrays_hook() noexcept;
    static void remove_hexrays_hook() noexcept;
    static bool has_report_for_ea(ea_t ea);

    static VmpImportSummary import_devirt_report(
        const VmpDevirtReport& report,
        ea_t target_ea_override = BADADDR,
        bool show_viewer = true,
        std::string_view raw_json = {});

    static VmpImportSummary import_devirt_file(
        const std::string& json_path,
        ea_t target_ea_override = BADADDR,
        bool show_viewer = true);

    static bool import_devirt_file_dialog(const SmartDiffConfig& config);
    static bool lift_current_function(const SmartDiffConfig& config);
};

} // namespace smartdiff::ida_glue
