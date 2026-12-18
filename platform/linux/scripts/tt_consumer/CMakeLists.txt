cmake_minimum_required(VERSION 3.24)

project(tt_consumer C CXX)

set(CMAKE_C_STANDARD 11)

set(TT_DEPS_DIR "" CACHE PATH "Directory with the vpnlibs_* archives the adapter was built with")
set(TT_GENERATORS_DIR "" CACHE PATH "CMakeDeps generators directory with the Conan package configs")
set(TT_RUST_BUILD_DIR "release" CACHE STRING "Cargo build subdirectory (release or debug)")

if(TT_GENERATORS_DIR)
    list(PREPEND CMAKE_PREFIX_PATH "${TT_GENERATORS_DIR}")
endif()

find_package(Threads REQUIRED)
find_package(TrustTunnelClientLinux REQUIRED)

find_package(dns-libs CONFIG REQUIRED)
find_package(native_libs_common CONFIG REQUIRED)
find_package(libevent CONFIG REQUIRED)
find_package(magic_enum CONFIG REQUIRED)
find_package(klib CONFIG REQUIRED)
find_package(brotli CONFIG REQUIRED)
find_package(ZLIB CONFIG REQUIRED)
find_package(http_parser CONFIG REQUIRED)
find_package(ldns CONFIG REQUIRED)
find_package(nghttp2 CONFIG REQUIRED)
find_package(ngtcp2 CONFIG REQUIRED)
find_package(OpenSSL CONFIG REQUIRED)
find_package(cxxopts CONFIG REQUIRED)
find_package(tomlplusplus CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)

# Static archives must be ordered consumers first, providers after.
set(TT_VPNLIBS_ARCHIVES
    ${TT_DEPS_DIR}/trusttunnel/trusttunnel/libvpnlibs_trusttunnel.a
    ${TT_DEPS_DIR}/trusttunnel/core/libvpnlibs_core.a
    ${TT_DEPS_DIR}/net/libvpnlibs_net.a
    ${TT_DEPS_DIR}/tcpip/libvpnlibs_tcpip.a
    ${TT_DEPS_DIR}/common/libvpnlibs_common.a
    ${TT_DEPS_DIR}/trusttunnel/trusttunnel/rust_workspace/${TT_RUST_BUILD_DIR}/libtrusttunnel_subscription_ffi.a
)
foreach(archive IN LISTS TT_VPNLIBS_ARCHIVES)
    if(NOT EXISTS "${archive}")
        message(FATAL_ERROR "Transitive archive not found: ${archive}")
    endif()
endforeach()

add_executable(tt_consumer main.c)
set_target_properties(tt_consumer PROPERTIES LINKER_LANGUAGE CXX)
target_link_libraries(tt_consumer PRIVATE
    TrustTunnelClientLinux::trusttunnel
    Threads::Threads
    ${TT_VPNLIBS_ARCHIVES}
    dns-libs::dns-libs
    native_libs_common::native_libs_common
    libevent::libevent
    magic_enum::magic_enum
    klib::klib
    brotli::brotli
    ZLIB::ZLIB
    http_parser::http_parser
    ldns::ldns
    nghttp2::nghttp2
    ngtcp2::ngtcp2
    openssl::openssl
    cxxopts::cxxopts
    tomlplusplus::tomlplusplus
    nlohmann_json::nlohmann_json
)
