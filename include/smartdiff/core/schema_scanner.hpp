#pragma once

#include <smartdiff/core/model.hpp>

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace smartdiff {

struct MappedSectionView {
    std::string                   name;
    std::uint64_t                 rva{0};
    std::vector<std::uint8_t>     bytes;
    bool                          executable{false};
    bool                          writable{false};
};

class SchemaScanner {
public:
    // Scan mapped sections for MSVC x64 RTTI, Itanium RTTI, and Engine Schema / Reflection tables
    [[nodiscard]] static std::vector<SchemaClass> scan_image(
        std::uint64_t image_base,
        std::span<const MappedSectionView> sections);

    // Stamp VtableSlotAnchor metadata onto functions referenced by discovered RTTI/Schema vtables
    static void attach_vtable_anchors(
        std::span<const SchemaClass> schemas,
        std::vector<FunctionRecord>& functions);

    // Demangle MSVC RTTI type descriptor name (e.g. ".?AVPlayerController@game@@" -> "game::PlayerController")
    [[nodiscard]] static std::string demangle_msvc_rtti_name(std::string_view raw_td_name);
};

} // namespace smartdiff
