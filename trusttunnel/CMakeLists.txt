cmake_minimum_required(VERSION 3.24)
project(core C CXX)

include(ExternalProject)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 20)

set(VPN_LIB_DIR ${CMAKE_CURRENT_SOURCE_DIR}/..)
set(VPN_CORE_DIR ${VPN_LIB_DIR}/core)

# Resolve the version (TT_CLIENT_VERSION override -> git describe -> 0.0.0-git)
# and render the version header into the build dir (git-ignored).
include(${VPN_LIB_DIR}/cmake/version.cmake)
configure_file(
        ${CMAKE_CURRENT_SOURCE_DIR}/include/vpn/trusttunnel/version.h.in
        ${CMAKE_CURRENT_BINARY_DIR}/gen/vpn/trusttunnel/version.h
        @ONLY)

if (MSVC)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} /Zi /EHs-c- /W0")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} /Zi /EHs-c- /std:c++latest /W0")
endif (MSVC)

set(SOURCE_FILES
        src/config.cpp
        src/client.cpp
        src/utils.cpp
        src/connection_info.cpp
        src/auto_network_monitor.cpp
        src/persistent_ring_buffer.cpp
        src/subscription_refresh.cpp
        )

# The system extension mode is implemented for macOS only. iOS builds share the
# APPLE toolchain variables but support no system extensions, so exclude it there.
if (APPLE AND NOT IOS)
    list(APPEND SOURCE_FILES
            src/sysext.cpp
            src/trusttunnel_sysext.cpp
    )
endif ()

add_library(vpnlibs_trusttunnel EXCLUDE_FROM_ALL ${SOURCE_FILES})
set_target_properties(vpnlibs_trusttunnel PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(vpnlibs_trusttunnel PUBLIC include)
# Generated version.h wins over anything in the source tree.
target_include_directories(vpnlibs_trusttunnel BEFORE PUBLIC ${CMAKE_CURRENT_BINARY_DIR}/gen)

find_package(cxxopts REQUIRED)
find_package(magic_enum REQUIRED)
find_package(tomlplusplus REQUIRED)
find_package(nlohmann_json REQUIRED)

target_link_libraries(vpnlibs_trusttunnel vpnlibs_core cxxopts::cxxopts)
target_link_libraries(vpnlibs_trusttunnel magic_enum::magic_enum)
target_link_libraries(vpnlibs_trusttunnel tomlplusplus::tomlplusplus)
target_link_libraries(vpnlibs_trusttunnel nlohmann_json::nlohmann_json)
if (NOT MSVC)
    target_compile_options(vpnlibs_trusttunnel PRIVATE "-fno-exceptions")
endif (NOT MSVC)

if (APPLE AND NOT IOS)
    # Bookmark creation for the sandboxed system extension host app.
    target_link_libraries(vpnlibs_trusttunnel "-framework CoreFoundation")
endif ()

target_compile_definitions(vpnlibs_trusttunnel PUBLIC TOML_EXCEPTIONS=0)
target_compile_definitions(vpnlibs_trusttunnel PUBLIC _HAS_EXCEPTIONS=0)
target_compile_definitions(vpnlibs_trusttunnel PUBLIC CXXOPTS_NO_RTTI=1 CXXOPTS_NO_EXCEPTIONS=1)

if (CMAKE_SYSTEM_PROCESSOR MATCHES "mips.*")
    target_link_libraries(vpnlibs_trusttunnel atomic)
endif ()

# The Conan provider turns a `zig cc -target <triple>` compiler into a plain
# `<triple>-cc` wrapper script (Conan, and cargo below, need a single
# executable); for a `<arch>-linux-musl*-gcc` toolchain it hands back
# CMAKE_C_COMPILER unchanged.
if (COMMAND conan_compiler_executable)
    conan_compiler_executable(C TT_C_COMPILER)
else ()
    set(TT_C_COMPILER "${CMAKE_C_COMPILER}")
endif ()

# Whether the C compiler is `zig cc`. The provider rewrites CMAKE_C_COMPILER to
# the wrapper in place, so it can no longer be told apart from TT_C_COMPILER by
# comparison; is_zig_compiler reports it regardless of that substitution.
if (COMMAND is_zig_compiler)
    is_zig_compiler(C TT_C_COMPILER_IS_ZIG)
else ()
    set(TT_C_COMPILER_IS_ZIG FALSE)
endif ()

if (TT_C_COMPILER MATCHES ".*-musl(eabi)?(sf)?-.*")
    add_link_options(-static)
    target_link_libraries(vpnlibs_trusttunnel atomic)
endif ()

set(EXE_SOURCE_FILES
        src/trusttunnel_client.cpp
)

if (APPLE)
    list(APPEND EXE_SOURCE_FILES
            src/AppleSleepNotifier.mm
    )
endif ()

 if (WIN32)
     configure_file(
             ${CMAKE_CURRENT_SOURCE_DIR}/trusttunnel_client.rc.in
             ${CMAKE_CURRENT_BINARY_DIR}/gen/trusttunnel_client.rc
             @ONLY)
     list(APPEND EXE_SOURCE_FILES
             ${CMAKE_CURRENT_BINARY_DIR}/gen/trusttunnel_client.rc
     )
 endif ()

add_executable(trusttunnel_client EXCLUDE_FROM_ALL ${EXE_SOURCE_FILES})
target_link_libraries(trusttunnel_client vpnlibs_trusttunnel)
if (CMAKE_SYSTEM_PROCESSOR MATCHES "mips.*")
    find_package(mimalloc REQUIRED)
    target_link_libraries(trusttunnel_client mimalloc-static)
endif ()
if (NOT MSVC)
    target_compile_options(trusttunnel_client PRIVATE "-fno-exceptions")
endif (NOT MSVC)

if (APPLE)
    target_link_libraries(trusttunnel_client "-framework IOKit")
endif ()

if (WIN32)
    target_link_libraries(trusttunnel_client Advapi32)
endif ()

if (CMAKE_BUILD_TYPE STREQUAL "Debug")
    set(TARGET_SUBDIR debug)
else ()
    set(CARGO_BUILD_TYPE --release)
    set(TARGET_SUBDIR release)
endif ()

set(RUST_WORKSPACE_TARGET_DIR ${CMAKE_CURRENT_BINARY_DIR}/rust_workspace)
set(DEEPLINK_FFI_STATICLIB_NAME ${CMAKE_STATIC_LIBRARY_PREFIX}trusttunnel_deeplink_ffi${CMAKE_STATIC_LIBRARY_SUFFIX})
set(DEEPLINK_FFI_LIBNAME ${DEEPLINK_FFI_STATICLIB_NAME})

set(CARGO_ENV_RUSTFLAGS "RUSTFLAGS=")
if (ANDROID)
    if (ANDROID_ABI STREQUAL "arm64-v8a")
        set(CARGO_TARGET ndk --target=aarch64-linux-android --platform=21 build)
        set(TARGET_SUBDIR "aarch64-linux-android/${TARGET_SUBDIR}")
    elseif (ANDROID_ABI STREQUAL "armeabi-v7a")
        set(CARGO_TARGET ndk --target=armv7-linux-androideabi --platform=21 build)
        set(TARGET_SUBDIR "armv7-linux-androideabi/${TARGET_SUBDIR}")
    elseif (ANDROID_ABI STREQUAL "x86_64")
        set(CARGO_TARGET ndk --target=x86_64-linux-android --platform=21 build)
        set(TARGET_SUBDIR "x86_64-linux-android/${TARGET_SUBDIR}")
    elseif (ANDROID_ABI STREQUAL "x86")
        set(CARGO_TARGET ndk --target=i686-linux-android --platform=21 build)
        set(TARGET_SUBDIR "i686-linux-android/${TARGET_SUBDIR}")
    else ()
        message(FATAL_ERROR "Unsupported Android ABI: ${ANDROID_ABI}")
    endif ()
    if (DEFINED ENV{ANDROID_HOME})
        set(ANDROID_HOME_VAR "ANDROID_HOME=$ENV{ANDROID_HOME}")
    endif ()
elseif (APPLE)
    if (CMAKE_SYSTEM_NAME STREQUAL "iOS")
        string(TOLOWER "${CMAKE_OSX_SYSROOT}" CMAKE_OSX_SYSROOT_LOWER)
        if (CMAKE_OSX_SYSROOT_LOWER MATCHES "simulator")
            if (CMAKE_OSX_ARCHITECTURES STREQUAL "arm64")
                set(CARGO_TARGET --target aarch64-apple-ios-sim)
                set(TARGET_SUBDIR "aarch64-apple-ios-sim/${TARGET_SUBDIR}")
            else ()
                set(CARGO_TARGET --target x86_64-apple-ios)
                set(TARGET_SUBDIR "x86_64-apple-ios/${TARGET_SUBDIR}")
            endif ()
        else ()
            set(CARGO_TARGET --target aarch64-apple-ios)
            set(TARGET_SUBDIR "aarch64-apple-ios/${TARGET_SUBDIR}")
        endif ()
    elseif (CMAKE_OSX_ARCHITECTURES STREQUAL "x86_64")
        set(CARGO_TARGET --target x86_64-apple-darwin)
        set(TARGET_SUBDIR "x86_64-apple-darwin/${TARGET_SUBDIR}")
    elseif (CMAKE_OSX_ARCHITECTURES STREQUAL "arm64")
        set(CARGO_TARGET --target aarch64-apple-darwin)
        set(TARGET_SUBDIR "aarch64-apple-darwin/${TARGET_SUBDIR}")
    endif ()
endif ()

if (WIN32 AND MSVC)
    if (DEFINED ENV{VSCMD_ARG_TGT_ARCH})
        set(MSVC_TARGET_ARCH "$ENV{VSCMD_ARG_TGT_ARCH}")
    elseif (DEFINED CMAKE_C_COMPILER_ARCHITECTURE_ID)
        set(MSVC_TARGET_ARCH "${CMAKE_C_COMPILER_ARCHITECTURE_ID}")
    endif ()

    string(TOLOWER "${MSVC_TARGET_ARCH}" MSVC_TARGET_ARCH_LOWER)
    if (MSVC_TARGET_ARCH_LOWER STREQUAL "x86")
        set(RUST_TARGET_TRIPLE i686-pc-windows-msvc)
    elseif (MSVC_TARGET_ARCH_LOWER STREQUAL "arm64")
        set(RUST_TARGET_TRIPLE aarch64-pc-windows-msvc)
    else ()
        set(RUST_TARGET_TRIPLE x86_64-pc-windows-msvc)
    endif ()

    set(CARGO_TARGET --target ${RUST_TARGET_TRIPLE})
    set(TARGET_SUBDIR "${RUST_TARGET_TRIPLE}/${TARGET_SUBDIR}")
    set(CARGO_ENV_RUSTFLAGS RUSTFLAGS=-Ctarget-feature=+crt-static)
endif ()

if (CMAKE_SYSTEM_NAME MATCHES "Linux")
    # zig names the 32-bit arm target `arm-linux-musleabi`, the gcc toolchains
    # `armv7-linux-musleabi`.
    if (TT_C_COMPILER MATCHES "arm(v7)?.*-linux-musleabi")
        set(MUSL_ARCH "armv7")
    elseif (TT_C_COMPILER MATCHES "aarch64.*-linux-musl")
        set(MUSL_ARCH "aarch64")
    elseif (TT_C_COMPILER MATCHES "x86_64.*-linux-musl")
        set(MUSL_ARCH "x86_64")
    elseif (TT_C_COMPILER MATCHES "mipsel.*-linux-musl")
        set(MUSL_ARCH "mipsel")
        set(CARGO_CHANNEL "+nightly")
        set(CARGO_EXTRA_ARGS "-Zbuild-std=std,panic_abort")
    elseif (TT_C_COMPILER MATCHES "mips.*-linux-musl")
        set(MUSL_ARCH "mips")
        set(CARGO_CHANNEL "+nightly")
        set(CARGO_EXTRA_ARGS "-Zbuild-std=std,panic_abort")
    endif ()

    if (MUSL_ARCH)
        if (MUSL_ARCH MATCHES "armv7")
            set(RUST_TARGET_TRIPLE "armv7-unknown-linux-musleabi")
        else ()
            set(RUST_TARGET_TRIPLE "${MUSL_ARCH}-unknown-linux-musl")
        endif ()
        set(CARGO_TARGET --target ${RUST_TARGET_TRIPLE})
        set(TARGET_SUBDIR "${RUST_TARGET_TRIPLE}/${TARGET_SUBDIR}")
        set(CARGO_ENV_CC CC=${TT_C_COMPILER})
        set(CARGO_ENV_RUSTFLAGS "RUSTFLAGS=-Clinker=${TT_C_COMPILER} -Ctarget-feature=+crt-static -Clink-self-contained=no -Clink-arg=-no-pie")

        if (TT_C_COMPILER_IS_ZIG)
            # TT_C_COMPILER is the zig wrapper (`<zig triple>-cc`), which already
            # carries `-target <zig triple>`. Left to itself, cc-rs would append
            # the Rust triple (`--target=armv7-unknown-linux-musleabi`), which
            # zig cannot parse. CRATE_CC_NO_DEFAULTS drops the flags cc-rs adds
            # on its own and leaves the wrapper's target in place.
            set(CARGO_ENV_CC_NO_DEFAULTS "CRATE_CC_NO_DEFAULTS=1")

            # CRATE_CC_NO_DEFAULTS also drops cc-rs' `-O` flag. Without one, zig
            # compiles C code (ring's BoringSSL) in its Debug mode with UBSan checks.
            if (NOT CMAKE_BUILD_TYPE STREQUAL "Debug")
                set(CARGO_ENV_CFLAGS "CFLAGS_${RUST_TARGET_TRIPLE}=-O3")
            endif ()
        endif ()
    elseif (CMAKE_CROSSCOMPILING)
        message(WARNING "Unexpected compiler, the Rust client FFI won't be cross-compiled")
    endif ()
endif ()

message("Rust target triple: ${RUST_TARGET_TRIPLE}")

set(DEEPLINK_FFI_LIBFILE "${RUST_WORKSPACE_TARGET_DIR}/${TARGET_SUBDIR}/${DEEPLINK_FFI_LIBNAME}")
set(SUBSCRIPTION_FFI_STATICLIB_NAME ${CMAKE_STATIC_LIBRARY_PREFIX}trusttunnel_subscription_ffi${CMAKE_STATIC_LIBRARY_SUFFIX})
set(SUBSCRIPTION_FFI_LIBFILE "${RUST_WORKSPACE_TARGET_DIR}/${TARGET_SUBDIR}/${SUBSCRIPTION_FFI_STATICLIB_NAME}")
set(CLIENT_FFI_STATICLIB_NAME ${CMAKE_STATIC_LIBRARY_PREFIX}trusttunnel_client_ffi${CMAKE_STATIC_LIBRARY_SUFFIX})
set(CLIENT_FFI_LIBFILE "${RUST_WORKSPACE_TARGET_DIR}/${TARGET_SUBDIR}/${CLIENT_FFI_STATICLIB_NAME}")

if (ANDROID)
    ExternalProject_Add(trusttunnel_rust
            SOURCE_DIR ${CMAKE_CURRENT_SOURCE_DIR}
            BUILD_IN_SOURCE TRUE
            BUILD_ALWAYS TRUE
            UPDATE_COMMAND ""
            PATCH_COMMAND ""
            CONFIGURE_COMMAND ""
            BUILD_COMMAND ${CMAKE_COMMAND} -E env CARGO_BUILD_TARGET_DIR=${RUST_WORKSPACE_TARGET_DIR} TT_CLIENT_VERSION=${TT_CLIENT_VERSION_FULL} ${ANDROID_HOME_VAR}
            cargo ${CARGO_TARGET}
            ${CARGO_BUILD_TYPE}
            --package trusttunnel-deeplink-ffi
            --package trusttunnel-subscription-ffi
            TEST_COMMAND ""
            INSTALL_COMMAND ""
            BUILD_BYPRODUCTS ${DEEPLINK_FFI_LIBFILE} ${SUBSCRIPTION_FFI_LIBFILE}
            )
    set(DEEPLINK_FFI_BUILD_TARGET trusttunnel_rust)
else ()
    ExternalProject_Add(trusttunnel_rust
            SOURCE_DIR ${CMAKE_CURRENT_SOURCE_DIR}
            BUILD_ALWAYS TRUE
            UPDATE_COMMAND ""
            PATCH_COMMAND ""
            CONFIGURE_COMMAND ""
            BUILD_COMMAND ${CMAKE_COMMAND} -E env CARGO_BUILD_TARGET_DIR=${RUST_WORKSPACE_TARGET_DIR} TT_CLIENT_VERSION=${TT_CLIENT_VERSION_FULL} ${CARGO_ENV_CC} "${CARGO_ENV_RUSTFLAGS}" ${CARGO_ENV_CC_NO_DEFAULTS} ${CARGO_ENV_CFLAGS}
            cargo ${CARGO_CHANNEL} build ${CARGO_EXTRA_ARGS}
            --manifest-path=<SOURCE_DIR>/Cargo.toml ${CARGO_BUILD_TYPE} ${CARGO_TARGET}
            --workspace
            TEST_COMMAND ""
            INSTALL_COMMAND ""
            BUILD_BYPRODUCTS ${DEEPLINK_FFI_LIBFILE} ${CLIENT_FFI_LIBFILE} ${SUBSCRIPTION_FFI_LIBFILE}
            )
    set(DEEPLINK_FFI_BUILD_TARGET trusttunnel_rust)
endif ()

add_library(trusttunnel_deeplink_ffi STATIC IMPORTED GLOBAL)
set_target_properties(trusttunnel_deeplink_ffi PROPERTIES
    IMPORTED_LOCATION "${DEEPLINK_FFI_LIBFILE}"
    INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/deeplink-ffi/include"
)
add_dependencies(trusttunnel_deeplink_ffi ${DEEPLINK_FFI_BUILD_TARGET})

add_library(trusttunnel_subscription_ffi STATIC IMPORTED GLOBAL)
set_target_properties(trusttunnel_subscription_ffi PROPERTIES
    IMPORTED_LOCATION "${SUBSCRIPTION_FFI_LIBFILE}"
    INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/subscription-ffi/include"
)
if (WIN32)
    target_link_libraries(trusttunnel_subscription_ffi INTERFACE Bcrypt)
endif ()
add_dependencies(trusttunnel_subscription_ffi ${DEEPLINK_FFI_BUILD_TARGET})
target_link_libraries(vpnlibs_trusttunnel trusttunnel_subscription_ffi)

if (NOT ANDROID)
    add_library(trusttunnel_client_ffi STATIC IMPORTED GLOBAL)
    set_target_properties(trusttunnel_client_ffi PROPERTIES
        IMPORTED_LOCATION "${CLIENT_FFI_LIBFILE}"
        INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/client-ffi/include;${CMAKE_CURRENT_SOURCE_DIR}/deeplink-ffi/include"
    )
    add_dependencies(trusttunnel_client_ffi ${DEEPLINK_FFI_BUILD_TARGET})

    target_link_libraries(trusttunnel_client trusttunnel_client_ffi)
endif ()
# System libraries required by the Rust standard library linked into the client.
if (WIN32)
    target_link_libraries(trusttunnel_client bcrypt userenv ws2_32 ntdll)
elseif (UNIX AND NOT APPLE AND NOT ANDROID)
    target_link_libraries(trusttunnel_client dl pthread m)
endif ()

enable_testing()
if (NOT ANDROID)
    add_dependencies(tests
            trusttunnel_client
            vpnlibs_trusttunnel
            )

    add_test(NAME trusttunnel_client_setup_wizard_help
            COMMAND $<TARGET_FILE:trusttunnel_client> --setup-wizard --help)
    set_tests_properties(trusttunnel_client_setup_wizard_help PROPERTIES
            PASS_REGULAR_EXPRESSION "Usage: trusttunnel_client --setup-wizard")

    set(SETUP_WIZARD_TEST_DIR "${CMAKE_CURRENT_BINARY_DIR}/setup_wizard_test")
    file(MAKE_DIRECTORY "${SETUP_WIZARD_TEST_DIR}")
    add_test(NAME trusttunnel_client_setup_wizard_noninteractive
            COMMAND $<TARGET_FILE:trusttunnel_client> --setup-wizard -m non-interactive
                    -a 127.0.0.1:443 -n vpn.example.com -c user:password
                    --settings trusttunnel_client.toml)
    set_tests_properties(trusttunnel_client_setup_wizard_noninteractive PROPERTIES
            WORKING_DIRECTORY "${SETUP_WIZARD_TEST_DIR}"
            PASS_REGULAR_EXPRESSION "Setup Complete!")
endif ()

link_libraries(vpnlibs_trusttunnel)
include(${VPN_LIB_DIR}/cmake/add_unit_test.cmake)
set(TEST_DIR ${CMAKE_CURRENT_SOURCE_DIR}/test)

add_unit_test(test_persistent_ring_buffer "${TEST_DIR}" "" TRUE TRUE)
add_unit_test(test_trusttunnel_config "${TEST_DIR}" "" TRUE TRUE)
if (APPLE AND NOT IOS)
    add_unit_test(test_sysext "${TEST_DIR}" "" TRUE TRUE)
endif ()
