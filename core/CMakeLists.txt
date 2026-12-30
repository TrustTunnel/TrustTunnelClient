cmake_minimum_required(VERSION 3.24)
project(core C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 20)

set(VPN_LIB_DIR ${CMAKE_CURRENT_SOURCE_DIR}/..)
set(THIRD_PARTY_DIR ${VPN_LIB_DIR}/third-party)
set(VPNCORE_SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/src)

set(SOURCE_FILES
        ${VPNCORE_SRC_DIR}/dns_proxy_accessor.cpp
        ${VPNCORE_SRC_DIR}/vpn_client.cpp
        ${VPNCORE_SRC_DIR}/vpn_manager.cpp
        ${VPNCORE_SRC_DIR}/vpn_fsm.cpp
        ${VPNCORE_SRC_DIR}/tunnel.cpp
        ${VPNCORE_SRC_DIR}/socks_listener.cpp
        ${VPNCORE_SRC_DIR}/tun_device_listener.cpp
        ${VPNCORE_SRC_DIR}/http2_upstream.cpp
        ${VPNCORE_SRC_DIR}/upstream_multiplexer.cpp
        ${VPNCORE_SRC_DIR}/http_udp_multiplexer.cpp
        ${VPNCORE_SRC_DIR}/http_icmp_multiplexer.cpp
        ${VPNCORE_SRC_DIR}/direct_upstream.cpp
        ${VPNCORE_SRC_DIR}/fake_upstream.cpp
        ${VPNCORE_SRC_DIR}/utils.cpp
        ${VPNCORE_SRC_DIR}/domain_filter.cpp
        ${VPNCORE_SRC_DIR}/domain_extractor.cpp
        ${VPNCORE_SRC_DIR}/memory_buffer.cpp
        ${VPNCORE_SRC_DIR}/memfile_buffer.cpp
        ${VPNCORE_SRC_DIR}/single_upstream_connector.cpp
        ${VPNCORE_SRC_DIR}/fallbackable_upstream_connector.cpp
        ${VPNCORE_SRC_DIR}/icmp_manager.cpp
        ${VPNCORE_SRC_DIR}/vpn_dns_resolver.cpp
        ${VPNCORE_SRC_DIR}/vpn_connection.cpp
        ${VPNCORE_SRC_DIR}/connection_statistics.cpp
        ${VPNCORE_SRC_DIR}/dns_handler.cpp
        ${VPNCORE_SRC_DIR}/dns_client.cpp
)
if (NOT DISABLE_HTTP3)
    list(APPEND SOURCE_FILES ${VPNCORE_SRC_DIR}/http3_upstream.cpp)
endif()

add_library(vpnlibs_core STATIC EXCLUDE_FROM_ALL ${SOURCE_FILES})
set_target_properties(vpnlibs_core PROPERTIES POSITION_INDEPENDENT_CODE ON)
if (MSVC)
    target_compile_definitions(vpnlibs_core PRIVATE _UNICODE UNICODE)
endif()

target_include_directories(vpnlibs_core PUBLIC include)

find_package(klib REQUIRED)
find_package(magic_enum REQUIRED)
find_package(libevent REQUIRED)
find_package(dns-libs REQUIRED)

if(NOT TARGET vpnlibs_common)
    add_subdirectory(${VPN_LIB_DIR}/common ${CMAKE_BINARY_DIR}/common)
endif(NOT TARGET vpnlibs_common)

if(NOT TARGET vpnlibs_net)
    add_subdirectory(${VPN_LIB_DIR}/net ${CMAKE_BINARY_DIR}/net)
endif(NOT TARGET vpnlibs_net)

target_link_libraries(vpnlibs_core vpnlibs_common vpnlibs_net)
target_link_libraries(vpnlibs_core klib::klib magic_enum::magic_enum libevent::libevent)
target_link_libraries(vpnlibs_core dns-libs::dns-libs)

if(NOT TARGET vpnlibs_tcpip)
    add_subdirectory(${VPN_LIB_DIR}/tcpip ${CMAKE_BINARY_DIR}/tcpip)
endif(NOT TARGET vpnlibs_tcpip)

target_link_libraries(vpnlibs_core vpnlibs_tcpip)

set(TEST_DIR ${CMAKE_CURRENT_SOURCE_DIR}/test)

enable_testing()

add_library(mock_dns_server STATIC EXCLUDE_FROM_ALL test/mock_dns_server.cpp)
target_link_libraries(mock_dns_server vpnlibs_core)

link_libraries(gtest::gtest)
include(${VPN_LIB_DIR}/cmake/add_unit_test.cmake)
include(${VPN_LIB_DIR}/cmake/add_live_test.cmake)
set(TEST_EXTRA_INCLUDES ${VPNCORE_SRC_DIR} ${THIRD_PARTY_DIR}/klib)

# do not link `VpnClient` tests against the mocked library as it mocks `VpnClient` also
add_unit_test(test_vpn_client_fsm "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE TRUE)
target_link_libraries(test_vpn_client_fsm PRIVATE vpnlibs_core)
add_live_test(test_vpn_client_live "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE TRUE)
target_link_libraries(test_vpn_client_live PRIVATE vpnlibs_core)
add_unit_test(test_dns_routing "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE TRUE)
target_link_libraries(test_dns_routing PRIVATE vpnlibs_core mock_dns_server)
add_unit_test(test_socks_idle_close "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE TRUE)
target_link_libraries(test_socks_idle_close PRIVATE vpnlibs_core)
add_unit_test(test_tun_udp_forwarding "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE TRUE)
set(TUN_UDP_TEST_LWIP_DIR "${THIRD_PARTY_DIR}/lwip/lwip/src")
set(TUN_UDP_TEST_LWIP_MEM "${TUN_UDP_TEST_LWIP_DIR}/core/mem.c")
set_source_files_properties("${TUN_UDP_TEST_LWIP_MEM}" PROPERTIES
        COMPILE_DEFINITIONS mem_malloc=tun_udp_real_mem_malloc)
target_sources(test_tun_udp_forwarding PRIVATE "${TUN_UDP_TEST_LWIP_MEM}")
target_include_directories(test_tun_udp_forwarding PRIVATE
        "${TUN_UDP_TEST_LWIP_DIR}/include"
        "${VPN_LIB_DIR}/tcpip/src")
target_link_libraries(test_tun_udp_forwarding PRIVATE vpnlibs_core)
add_unit_test(test_http2_upstream "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE TRUE)
target_link_libraries(test_http2_upstream PRIVATE vpnlibs_core)
if (NOT DISABLE_HTTP3)
    add_unit_test(test_http3_upstream_handoff "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE TRUE)
    target_link_libraries(test_http3_upstream_handoff PRIVATE vpnlibs_core)
endif()

set(MOCKED_SOURCE_FILES
        ${SOURCE_FILES}
        ${TEST_DIR}/test_mock_c.cpp
        ${TEST_DIR}/test_mock_vpn_client.cpp
)
list(REMOVE_ITEM MOCKED_SOURCE_FILES
        ${VPNCORE_SRC_DIR}/vpn_client.cpp
)
add_library(vpnlibs_core_mocked STATIC EXCLUDE_FROM_ALL
        ${MOCKED_SOURCE_FILES}
    )

if (MSVC)
    target_compile_definitions(vpnlibs_core_mocked PRIVATE _UNICODE UNICODE)
endif (MSVC)

set(MOCKED_FUNCTIONS
        locations_pinger_start
    )

foreach(FN ${MOCKED_FUNCTIONS})
    target_compile_definitions(vpnlibs_core_mocked PRIVATE ${FN}=MOCK_${FN})
endforeach(FN ${MOCKED_FUNCTIONS})

target_link_libraries(vpnlibs_core_mocked vpnlibs_common vpnlibs_net vpnlibs_tcpip)
target_link_libraries(vpnlibs_core_mocked klib::klib magic_enum::magic_enum libevent::libevent)
target_link_libraries(vpnlibs_core_mocked dns-libs::dns-libs)
target_include_directories(vpnlibs_core_mocked PUBLIC include)

link_libraries(vpnlibs_core_mocked)
add_library(mock_dns_server_2 STATIC EXCLUDE_FROM_ALL test/mock_dns_server.cpp)
target_link_libraries(mock_dns_server_2 vpnlibs_core_mocked)
link_libraries(mock_dns_server_2)

target_include_directories(vpnlibs_core_mocked PUBLIC ${TEST_EXTRA_INCLUDES})

add_unit_test(test_domain_filter "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE FALSE)
add_unit_test(test_utils "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE FALSE)
add_unit_test(test_domain_extractor "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE FALSE)
add_unit_test(test_domain_extractor_split "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE FALSE)

add_unit_test(test_tunnel "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE TRUE)
add_unit_test(test_memory_buffer "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE TRUE)
add_unit_test(test_memfile_buffer "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE TRUE)
add_unit_test(test_upstream_multiplexer "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE TRUE)
add_unit_test(test_single_upstream_connector "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE TRUE)
add_unit_test(test_fallbackable_upstream_connector "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE TRUE)
add_unit_test(test_vpn_dns_resolver "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE TRUE)
add_unit_test(test_quic_connection_migration "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE TRUE)
add_unit_test(test_connection_statistics "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE TRUE)
add_unit_test(test_http_udp_multiplexer "${TEST_DIR}" "${TEST_EXTRA_INCLUDES}" TRUE TRUE)

add_unit_test(test_vpn_manager_fsm ${TEST_DIR} "${TEST_EXTRA_INCLUDES}" TRUE TRUE)
add_unit_test(test_vpn_manager_fsm_recovery ${TEST_DIR} "${TEST_EXTRA_INCLUDES}" TRUE TRUE)
