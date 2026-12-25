cmake_minimum_required(VERSION 3.24)

project(tt_consumer C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

find_package(TrustTunnelClientLinux REQUIRED)

add_executable(tt_consumer main.c)
target_link_libraries(tt_consumer PRIVATE TrustTunnelClientLinux::trusttunnel)
