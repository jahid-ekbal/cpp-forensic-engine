cmake_minimum_required(VERSION 3.20)
project(RegixForensicEngine VERSION 7.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Portable static MSVC runtime (/MT in Release, /MTd in Debug) so x64 .exe has zero VC++ DLL dependency
if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

add_compile_definitions(UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)

# Vendored SQLite (C amalgamation, compiled without project-level warnings)
add_library(sqlite3_static STATIC
    third_party/sqlite/sqlite3.c
)
target_include_directories(sqlite3_static PUBLIC third_party/sqlite)
if(MSVC)
    target_compile_options(sqlite3_static PRIVATE /W0)
endif()

# Headless Core Forensic Library (zero UI dependencies)
add_library(regix_core STATIC
    core/common/string_util.cpp
    core/common/signature.cpp
    core/crypto/hash.cpp
    core/crypto/pe_analyzer.cpp
    core/rules/rule_engine.cpp
    core/cloud/virustotal_client.cpp
    core/scanners/system_scanners.cpp
    core/scanners/memory_storage_scanners.cpp
    core/scanners/forensic_artifact_scanners.cpp
    core/timeline/report_builder.cpp
    core/export/exporter.cpp
    core/engine.cpp
)
target_include_directories(regix_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    third_party
    third_party/sqlite
)
target_link_libraries(regix_core PUBLIC
    sqlite3_static
    bcrypt
    crypt32
    wintrust
    winhttp
    psapi
    dwmapi
    wevtapi
    advapi32
    shell32
    user32
)
if(MSVC)
    target_compile_options(regix_core PRIVATE /W4 /permissive- /utf-8)
endif()

# Vendored Dear ImGui + Win32 + DX11 backend
add_library(imgui_static STATIC
    third_party/imgui/imgui.cpp
    third_party/imgui/imgui_draw.cpp
    third_party/imgui/imgui_tables.cpp
    third_party/imgui/imgui_widgets.cpp
    third_party/imgui/backends/imgui_impl_win32.cpp
    third_party/imgui/backends/imgui_impl_dx11.cpp
)
target_include_directories(imgui_static PUBLIC
    third_party/imgui
    third_party/imgui/backends
)
if(MSVC)
    target_compile_options(imgui_static PRIVATE /W0)
endif()

# GUI + Optional --cli Executable (UAC requireAdministrator manifest + custom icon & telemetry assets embedded)
add_executable(RegixScanner WIN32
    app/main.cpp
    app/cli/cli_runner.cpp
    app/ui/theme.cpp
    app/ui/widgets.cpp
    app/ui/texture_loader.cpp
    app/ui/regix_app.cpp
    app/assets/app.rc
)
target_include_directories(RegixScanner PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(RegixScanner PRIVATE
    regix_core
    imgui_static
    d3d11
    dxgi
    d3dcompiler
    windowscodecs
    ole32
    comdlg32
    shell32
    user32
)
if(MSVC)
    target_compile_options(RegixScanner PRIVATE /W4 /permissive- /utf-8)
    # Embed UAC requireAdministrator + DPI manifest directly
    target_link_options(RegixScanner PRIVATE
        "/MANIFEST:EMBED"
        "/MANIFESTINPUT:${CMAKE_CURRENT_SOURCE_DIR}/app/app.manifest"
        "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'"
    )
endif()

# Standalone Zero-Dependency Setup Installer (embeds Release RegixScanner.exe + regix.ico)
add_executable(RegixSetup WIN32
    installer/regix_installer.cpp
    installer/installer.rc
)
add_dependencies(RegixSetup RegixScanner)
target_include_directories(RegixSetup PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(RegixSetup PRIVATE
    comctl32
    ole32
    shell32
    advapi32
    user32
    gdi32
)
if(MSVC)
    target_compile_options(RegixSetup PRIVATE /W4 /permissive- /utf-8)
    target_link_options(RegixSetup PRIVATE
        "/MANIFEST:EMBED"
        "/MANIFESTINPUT:${CMAKE_CURRENT_SOURCE_DIR}/app/app.manifest"
        "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'"
    )
endif()

# Core Unit Tests
enable_testing()
add_executable(regix_tests
    tests/core_tests.cpp
)
target_include_directories(regix_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(regix_tests PRIVATE regix_core)
if(MSVC)
    target_compile_options(regix_tests PRIVATE /W4 /permissive- /utf-8)
endif()
add_test(NAME regix_core_tests COMMAND regix_tests)
