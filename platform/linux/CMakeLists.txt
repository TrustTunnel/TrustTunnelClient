cmake_minimum_required(VERSION 3.24)

set(ROOT_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../..)

if (CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR AND NOT CMAKE_INSTALL_PREFIX MATCHES "conan2")
    # Must be set before the first project() call so the Conan provider is active
    set(CMAKE_PROJECT_TOP_LEVEL_INCLUDES "${ROOT_DIR}/cmake/conan_bootstrap.cmake")
endif ()

project(trusttunnel_linux LANGUAGES C CXX)

if (CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
    # Standalone build: pull in the repository root for vpnlibs_trusttunnel, just like the other
    # platform adapters do. The repository root never adds this directory on its own.
    if (NOT TARGET vpnlibs_trusttunnel)
        add_subdirectory(${ROOT_DIR} ${CMAKE_BINARY_DIR}/trusttunnel)
    endif ()
endif ()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if (NOT MSVC)
    add_compile_options(-Wall -Wextra -Wpedantic)
endif ()

find_package(Threads REQUIRED)

include(CTest)

set(TRUSTTUNNEL_LINUX_INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR})

# ---------------------------------------------------------------------------
# Client library (static). Consumers link this and drive the client through the C API
# from include/trusttunnel/trusttunnel.h. It is static because the Conan dependencies are
# built without -fPIC, so they cannot be linked into a shared object here.
# ---------------------------------------------------------------------------
add_library(trusttunnel_linux STATIC
    src/trusttunnel.cpp
    src/vpn_controller.cpp
)
target_include_directories(trusttunnel_linux
    PUBLIC
        ${TRUSTTUNNEL_LINUX_INCLUDE_DIR}/include
    PRIVATE
        ${TRUSTTUNNEL_LINUX_INCLUDE_DIR}
)
target_link_libraries(trusttunnel_linux
    PUBLIC
        vpnlibs_trusttunnel
        Threads::Threads
)
set_target_properties(trusttunnel_linux PROPERTIES
    OUTPUT_NAME trusttunnel
)

# ---------------------------------------------------------------------------
# Installation rules: the layout doubles as the artifact archive contract.
# ---------------------------------------------------------------------------
include(GNUInstallDirs)
install(TARGETS trusttunnel_linux
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)
install(DIRECTORY include/trusttunnel
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

# Generate the package config relative to the actual install layout, so multiarch/lib64 prefixes work.
set(TT_LINUX_PACKAGE_CONFIG_LIB_DIR "${CMAKE_INSTALL_LIBDIR}")
set(TT_LINUX_PACKAGE_CONFIG_INCLUDE_DIR "${CMAKE_INSTALL_INCLUDEDIR}")
include(CMakePackageConfigHelpers)
configure_package_config_file(
    cmake/TrustTunnelClientLinuxConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/TrustTunnelClientLinuxConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/TrustTunnelClientLinux
    PATH_VARS TT_LINUX_PACKAGE_CONFIG_LIB_DIR TT_LINUX_PACKAGE_CONFIG_INCLUDE_DIR
)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/TrustTunnelClientLinuxConfig.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/TrustTunnelClientLinux
)
install(FILES ${ROOT_DIR}/LICENSE DESTINATION .)

# ---------------------------------------------------------------------------
# D-Bus daemon (optional: needs libsystemd and pkg-config)
# ---------------------------------------------------------------------------
find_package(PkgConfig)
if (PkgConfig_FOUND)
    pkg_check_modules(Libsystemd IMPORTED_TARGET libsystemd)
endif ()
if (PkgConfig_FOUND AND Libsystemd_FOUND)
    add_executable(trusttunneld
        daemon/main.cpp
        daemon/daemon.cpp
        daemon/event_bridge.cpp
        daemon/config_sanitize.cpp
    )
    target_include_directories(trusttunneld PRIVATE ${TRUSTTUNNEL_LINUX_INCLUDE_DIR})
    target_link_libraries(trusttunneld
        PRIVATE
            trusttunnel_linux
            PkgConfig::Libsystemd
    )

    configure_file(
        ${CMAKE_CURRENT_SOURCE_DIR}/daemon/resources/trusttunneld.service.in
        ${CMAKE_CURRENT_BINARY_DIR}/trusttunneld.service
        @ONLY
    )

    # Test helper: a stand-in polkitd for the Polkit smoke test
    if (BUILD_TESTING)
        add_executable(fake_polkit EXCLUDE_FROM_ALL test/fake_polkit.cpp)
        target_link_libraries(fake_polkit PRIVATE PkgConfig::Libsystemd)
    endif ()

    # Relative on purpose: an absolute path from pkg-config would break
    # `cmake --install --prefix <local>`. Override it for packaging if needed.
    set(TT_SYSTEMD_UNIT_DIR "lib/systemd/system" CACHE PATH "Systemd unit directory")

    install(TARGETS trusttunneld RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    install(FILES ${CMAKE_CURRENT_BINARY_DIR}/trusttunneld.service
        DESTINATION ${TT_SYSTEMD_UNIT_DIR})
    install(FILES daemon/resources/com.adguard.TrustTunnel.conf
        DESTINATION ${CMAKE_INSTALL_DATADIR}/dbus-1/system.d)
    install(FILES daemon/resources/com.adguard.TrustTunnel.xml
        DESTINATION ${CMAKE_INSTALL_DATADIR}/dbus-1/interfaces)
    install(FILES daemon/resources/com.adguard.TrustTunnel.policy
        DESTINATION ${CMAKE_INSTALL_DATADIR}/polkit-1/actions)
else ()
    message(STATUS "platform/linux: libsystemd not found - skipping the trusttunneld daemon")
endif ()

# ---------------------------------------------------------------------------
# Unit testing
# ---------------------------------------------------------------------------
if (BUILD_TESTING)
    find_package(GTest REQUIRED)

    set(TEST_DIR ${CMAKE_CURRENT_SOURCE_DIR}/test)
    include(${ROOT_DIR}/cmake/add_unit_test.cmake)

    # Tests include the library's private headers via "src/..." and link the static
    # library as a whole (its PUBLIC deps propagate vpnlibs_trusttunnel and Threads)
    add_unit_test(trusttunnel_capi_test "${TEST_DIR}" "${TRUSTTUNNEL_LINUX_INCLUDE_DIR}" TRUE TRUE)
    target_link_libraries(trusttunnel_capi_test PRIVATE trusttunnel_linux)

    add_unit_test(vpn_controller_test "${TEST_DIR}" "${TRUSTTUNNEL_LINUX_INCLUDE_DIR}" TRUE TRUE)
    target_link_libraries(vpn_controller_test PRIVATE trusttunnel_linux)

    # The sanitizer lives with the daemon, so compile its source into the test
    add_unit_test(config_sanitize_test "${TEST_DIR}" "${TRUSTTUNNEL_LINUX_INCLUDE_DIR}" TRUE TRUE)
    target_sources(config_sanitize_test PRIVATE daemon/config_sanitize.cpp)
    target_link_libraries(config_sanitize_test PRIVATE trusttunnel_linux)

    # The event bridge has no systemd dependency and is covered on its own
    add_unit_test(event_bridge_test "${TEST_DIR}" "${TRUSTTUNNEL_LINUX_INCLUDE_DIR}" TRUE TRUE)
    target_sources(event_bridge_test PRIVATE daemon/event_bridge.cpp)
    target_link_libraries(event_bridge_test PRIVATE trusttunnel_linux)

    # The Polkit smoke test needs the fake authority; it is built with the tests
    if (TARGET fake_polkit)
        add_dependencies(tests fake_polkit)
    endif ()

    # End-to-end smoke tests of the daemon's D-Bus API and the Polkit path. They need a
    # private bus (dbus-run-session) and are registered only where all pieces exist.
    if (TARGET trusttunneld AND TARGET fake_polkit)
        find_program(BUSCTL_EXECUTABLE busctl)
        find_program(DBUS_RUN_SESSION_EXECUTABLE dbus-run-session)
        if (BUSCTL_EXECUTABLE AND DBUS_RUN_SESSION_EXECUTABLE)
            add_test(NAME daemon_smoke
                COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/test/smoke_daemon.sh $<TARGET_FILE:trusttunneld>)
            set_tests_properties(daemon_smoke PROPERTIES TIMEOUT 60)

            add_test(NAME polkit_smoke
                COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/test/smoke_polkit.sh
                        $<TARGET_FILE:trusttunneld> $<TARGET_FILE:fake_polkit>)
            set_tests_properties(polkit_smoke PROPERTIES TIMEOUT 90)
        endif ()
    endif ()
endif ()
