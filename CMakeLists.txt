cmake_minimum_required(VERSION 3.27)
project(smartdiff VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(SMARTDIFF_BUILD_TESTS "Build SmartDiff host C++23 unit & benchmark tests" ON)
option(SMARTDIFF_BUILD_IDA   "Build SmartDiff IDA 9.3-9.5 native plugin and idalib CLI" OFF)
set(SMARTDIFF_IDASDK_TAG "v9.5.0-release" CACHE STRING "HexRaysSA/ida-sdk tag when IDASDK env is unset")

# ── MSVC Runtime Alignment (matches IDA SDK static/dynamic expectations) ────
if(MSVC AND SMARTDIFF_BUILD_IDA)
    if(NOT DEFINED CMAKE_MSVC_RUNTIME_LIBRARY)
        set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    endif()
endif()

# ── SQLite3 Amalgamation with FTS5 + WAL + JSON1 ───────────────────────────
add_library(smartdiff_sqlite3 STATIC
    third_party/sqlite3/sqlite3.c
)
target_include_directories(smartdiff_sqlite3 PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/sqlite3
)
target_compile_definitions(smartdiff_sqlite3 PUBLIC
    SQLITE_ENABLE_FTS5=1
    SQLITE_ENABLE_MATH_FUNCTIONS=1
    SQLITE_THREADSAFE=2
    SQLITE_DEFAULT_MEMSTATUS=0
    SQLITE_DEFAULT_WAL_SYNCHRONOUS=1
    SQLITE_OMIT_DEPRECATED=1
)
if(MSVC)
    target_compile_options(smartdiff_sqlite3 PRIVATE /W0 /O2)
else()
    target_compile_options(smartdiff_sqlite3 PRIVATE -w -O3)
endif()

# ── Portable IDA-Independent C++23 Core Library ────────────────────────────
add_library(smartdiff_core STATIC
    src/core/config.cpp
    src/core/fingerprint.cpp
    src/core/ptn_signature.cpp
    src/core/schema_scanner.cpp
    src/core/sdiff_store.cpp
    src/core/cascade_matcher.cpp
    src/core/search_engine.cpp
    src/core/llm_advisor.cpp
    src/core/vmp_report.cpp
)
target_include_directories(smartdiff_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(smartdiff_core PUBLIC smartdiff_sqlite3)
target_compile_features(smartdiff_core PUBLIC cxx_std_23)

if(WIN32)
    target_link_libraries(smartdiff_core PUBLIC winhttp)
    target_compile_definitions(smartdiff_core PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
endif()

if(MSVC)
    target_compile_options(smartdiff_core PRIVATE /W4 /EHsc /utf-8 /arch:AVX2 /MP)
else()
    target_compile_options(smartdiff_core PRIVATE -Wall -Wextra -mavx2 -mpopcnt)
endif()

# ── Host Unit & Integration Tests (Zero IDA Dependency) ────────────────────
if(SMARTDIFF_BUILD_TESTS)
    enable_testing()

    add_executable(smartdiff_tests
        tests/test_main.cpp
        tests/test_fingerprint.cpp
        tests/test_cascade_matcher.cpp
        tests/test_schema_and_search.cpp
    )
    target_link_libraries(smartdiff_tests PRIVATE smartdiff_core)
    if(MSVC)
        target_compile_options(smartdiff_tests PRIVATE /W4 /EHsc /utf-8 /arch:AVX2)
    endif()
    add_test(NAME smartdiff_unit_suite COMMAND smartdiff_tests)
endif()

# ── Native IDA Pro 9.3 - 9.5 Plugin (.dll) & Headless CLI (idalib) ─────────
if(SMARTDIFF_BUILD_IDA)
    include(FetchContent)
    set(FETCHCONTENT_UPDATES_DISCONNECTED ON CACHE BOOL
        "Avoid network checks on incremental rebuilds" FORCE)
    if(POLICY CMP0169)
        cmake_policy(SET CMP0169 OLD)
    endif()

    if(NOT DEFINED ENV{IDASDK} OR "$ENV{IDASDK}" STREQUAL "")
        message(STATUS "[SmartDiff] Fetching HexRaysSA/ida-sdk (${SMARTDIFF_IDASDK_TAG})...")
        FetchContent_Declare(
            smartdiff_idasdk
            GIT_REPOSITORY https://github.com/HexRaysSA/ida-sdk.git
            GIT_TAG        ${SMARTDIFF_IDASDK_TAG}
            GIT_SHALLOW    TRUE
        )
        FetchContent_GetProperties(smartdiff_idasdk)
        if(NOT smartdiff_idasdk_POPULATED)
            FetchContent_Populate(smartdiff_idasdk)
        endif()
        set(ENV{IDASDK} "${smartdiff_idasdk_SOURCE_DIR}/src")
    endif()

    set(IDASDK "$ENV{IDASDK}")
    message(STATUS "[SmartDiff] Using IDASDK=${IDASDK}")

    # Fetch 19h/idax C++23 wrapper when targeting SDK >= 9.4 (or 9.3 compat mode)
    FetchContent_Declare(
        idax
        GIT_REPOSITORY https://github.com/19h/idax.git
        GIT_TAG        master
        GIT_SHALLOW    TRUE
    )
    FetchContent_GetProperties(idax)
    if(NOT idax_POPULATED)
        FetchContent_Populate(idax)
    endif()

    include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/patch_idax.cmake)
    smartdiff_prepare_idax("${idax_SOURCE_DIR}" "${IDASDK}")

    if(SMARTDIFF_USE_IDAX_WRAPPER)
        add_subdirectory("${idax_SOURCE_DIR}" "${idax_BINARY_DIR}")
    else()
        list(PREPEND CMAKE_PREFIX_PATH "${IDASDK}/cmake")
        set(idasdk_DIR "${IDASDK}/cmake" CACHE PATH "IDA SDK cmake dir" FORCE)
        find_package(idasdk REQUIRED)
    endif()

    # Build native plugin DLL: smartdiff.dll
    ida_add_plugin(smartdiff
        SOURCES
            src/ida/microcode_deobf.cpp
            src/ida/vmp_bridge.cpp
            src/ida/snapshot_collector.cpp
            src/ida/migrator.cpp
            src/ida/update_interceptor.cpp
            src/ida/ui_panels.cpp
            src/ida/plugin_entry.cpp
    )
    target_include_directories(smartdiff PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${idax_SOURCE_DIR}/include
    )
    target_link_libraries(smartdiff PRIVATE smartdiff_core)
    if(SMARTDIFF_USE_IDAX_WRAPPER)
        target_link_libraries(smartdiff PRIVATE idax::idax)
        target_compile_definitions(smartdiff PRIVATE SMARTDIFF_HAS_IDAX=1)
    endif()
    target_compile_features(smartdiff PRIVATE cxx_std_23)
    target_compile_definitions(smartdiff PRIVATE USE_DANGEROUS_FUNCTIONS NOMINMAX WIN32_LEAN_AND_MEAN)
    set_property(TARGET smartdiff PROPERTY INTERPROCEDURAL_OPTIMIZATION FALSE)
    if(MSVC)
        target_compile_options(smartdiff PRIVATE /EHsc /utf-8 /arch:AVX2 /MP)
    endif()

    # Build headless idalib CLI: smartdiff_cli.exe
    if(TARGET idasdk::idalib)
        add_executable(smartdiff_cli
            src/cli/smartdiff_cli.cpp
            src/ida/snapshot_collector.cpp
            src/ida/migrator.cpp
            src/ida/vmp_bridge.cpp
        )
        target_include_directories(smartdiff_cli PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
            ${idax_SOURCE_DIR}/include
        )
        target_link_libraries(smartdiff_cli PRIVATE smartdiff_core idasdk::idalib)
        if(SMARTDIFF_USE_IDAX_WRAPPER)
            target_link_libraries(smartdiff_cli PRIVATE idax::idax)
            target_compile_definitions(smartdiff_cli PRIVATE SMARTDIFF_HAS_IDAX=1)
        endif()
        target_compile_features(smartdiff_cli PRIVATE cxx_std_23)
        target_compile_definitions(smartdiff_cli PRIVATE USE_DANGEROUS_FUNCTIONS NOMINMAX WIN32_LEAN_AND_MEAN)
        if(MSVC)
            target_compile_options(smartdiff_cli PRIVATE /EHsc /utf-8 /arch:AVX2)
        endif()
    endif()
endif()
