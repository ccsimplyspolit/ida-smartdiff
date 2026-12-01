# Deterministic CMake preparation for 19h/idax across IDA SDK 9.3, 9.4, and 9.5.
function(smartdiff_prepare_idax IDAX_DIR SDK_DIR)
    file(STRINGS "${SDK_DIR}/include/pro.h" _sdk_ver_line
        REGEX "^#[ \t]*define[ \t]+IDA_SDK_VERSION[ \t]+[0-9]+"
        LIMIT_COUNT 1)
    set(_sdk_ver 0)
    if(_sdk_ver_line MATCHES "IDA_SDK_VERSION[ \t]+([0-9]+)")
        set(_sdk_ver "${CMAKE_MATCH_1}")
    endif()
    message(STATUS "[SmartDiff] Detected IDA_SDK_VERSION=${_sdk_ver}")

    # 19h/idax targets IDA_SDK_VERSION >= 940 (9.4 and 9.5 with IDAX_VALIDATE_SDK95=ON).
    # For IDA 9.3 (930), our thin IDA glue compiles directly against idasdk::plugin + idax header concepts,
    # while for IDA 9.4/9.5 it links full idax::idax with Hex-Rays 9.5 handshake probe injected.
    if(_sdk_ver GREATER_EQUAL 940)
        set(SMARTDIFF_USE_IDAX_WRAPPER TRUE PARENT_SCOPE)

        # Inject Hex-Rays 9.4/9.5 dual handshake probe into idax if not yet upstream
        set(_probe_file "${IDAX_DIR}/src/detail/hexrays_probe.hpp")
        if(NOT EXISTS "${_probe_file}")
            file(WRITE "${_probe_file}" [=[
#pragma once
#include <hexrays.hpp>
#include <smartdiff/ida/hexrays_abi.hpp>
#include <atomic>

namespace ida::detail {

inline std::atomic<smartdiff::hexrays_abi::DecompilerLayout> g_smartdiff_hr_layout{
    smartdiff::hexrays_abi::DecompilerLayout::Unknown};

inline bool probe_hexrays(int flags = 0) {
    char kver[32] = {};
    const ssize_t klen = get_kernel_version(kver, sizeof(kver));
    const auto parsed = klen > 0
        ? smartdiff::hexrays_abi::parse_kernel_version(kver)
        : std::nullopt;
    for (const std::int64_t magic : smartdiff::hexrays_abi::handshake_probe_order(parsed)) {
        hexdsp_t* dummy = nullptr;
        if (callui(ui_broadcast, magic, &dummy, flags).i ==
            smartdiff::hexrays_abi::expected_handshake_reply(magic)) {
            g_smartdiff_hr_layout.store(
                smartdiff::hexrays_abi::layout_for_accepted_magic(magic, parsed),
                std::memory_order_relaxed);
            return get_hexdsp() != nullptr;
        }
    }
    return false;
}

inline std::uint64_t decompiler_member_byte_offset(const cexpr_t& e) {
    return smartdiff::hexrays_abi::normalize_member_byte_offset(
        static_cast<std::uint64_t>(e.m),
        e.exflags,
        g_smartdiff_hr_layout.load(std::memory_order_relaxed));
}

} // namespace ida::detail
]=])
            set(_decomp_cpp "${IDAX_DIR}/src/decompiler.cpp")
            if(EXISTS "${_decomp_cpp}")
                file(READ "${_decomp_cpp}" _dc_txt)
                if(NOT _dc_txt MATCHES "hexrays_probe\\.hpp")
                    string(REPLACE "#include <hexrays.hpp>"
                        "#include <hexrays.hpp>\n#include \"detail/hexrays_probe.hpp\""
                        _dc_txt "${_dc_txt}")
                    string(REPLACE "init_hexrays_plugin()"
                        "ida::detail::probe_hexrays()"
                        _dc_txt "${_dc_txt}")
                    file(WRITE "${_decomp_cpp}" "${_dc_txt}")
                endif()
            endif()
            file(READ "${IDAX_DIR}/CMakeLists.txt" _ic_txt)
            if(NOT _ic_txt MATCHES "SMARTDIFF_INC_INJECTED")
                string(APPEND _ic_txt "\n# SMARTDIFF_INC_INJECTED\ntarget_include_directories(idax PRIVATE \"${CMAKE_CURRENT_SOURCE_DIR}/include\")\n")
                file(WRITE "${IDAX_DIR}/CMakeLists.txt" "${_ic_txt}")
            endif()
        endif()
    else()
        set(SMARTDIFF_USE_IDAX_WRAPPER FALSE PARENT_SCOPE)
    endif()
endfunction()
