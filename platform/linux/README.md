# TrustTunnel Linux Adapter

Easy wrapper for the TrustTunnel VPN API on Linux: a self-contained shared C library with two
operations, `start` (takes a TOML configuration) and `stop`, mirroring the
[Windows adapter](../windows/README.md).

The library owns the VPN client lifecycle (modelled after the CLI client) and reports events
through callbacks:

```c
trusttunnel_start(toml_config, /*fall_into_recovery=*/false, on_state_changed, arg);
trusttunnel_stop();
```

For an in-process instance use the explicit form:

```c
trusttunnel_t *vpn = trusttunnel_start_ex(toml_config, false, on_state_changed, arg,
                                          on_connection_info, info_arg);
if (vpn == NULL) {
    /* invalid configuration or the client could not be created */
}
trusttunnel_stop_ex(vpn);
```

Callbacks are invoked from the library's internal threads. Do not run non-trivial work inside
them and do not call the library's functions without a context switch.

## Runtime requirements

- `/dev/net/tun` access and `CAP_NET_ADMIN` to create and configure the tunnel device;
- the TOML configuration is the same as the CLI client's (`trusttunnel_client.toml`);
- `libtrusttunnel.so` must be resolvable at runtime (next to the executable, in `LD_LIBRARY_PATH`,
  or in the system library path). Its C++ runtime (`libc++`/`libc++abi`) and every other
  dependency are already linked into the library, so the consumer needs nothing else.

## Building

```sh
cmake -S . -B cmake-build-relwithdebinfo -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
    -DCMAKE_CXX_FLAGS=-stdlib=libc++
cmake --build cmake-build-relwithdebinfo --target trusttunnel_linux
```

The shared target requires Clang with the static libc++ archives installed; use
`scripts/build_and_package.sh` for the supported build environment.

Tests live in `test/` and run through `ctest`. Test binaries are excluded from the default build
(`EXCLUDE_FROM_ALL`), so build the `tests` target explicitly before running them:

```sh
cmake --build cmake-build-relwithdebinfo --target tests
ctest --test-dir cmake-build-relwithdebinfo -R 'TrusttunnelCapiTest|VpnControllerTest'
```

## Consuming the installed package

```cmake
find_package(TrustTunnelClientLinux REQUIRED)
target_link_libraries(myapp PRIVATE TrustTunnelClientLinux::trusttunnel)
```

The package installs `libtrusttunnel.so`, `include/trusttunnel/trusttunnel.h`, and a generated
`TrustTunnelClientLinuxConfig.cmake` under the CMake config directory for the target library
directory (`lib/cmake/...`, or `lib64/cmake/...` on distributions that default to `lib64`).

The library is self-contained: all transitive dependencies and the C++ runtime (`libc++`/
`libc++abi`) are linked in, and only the four C API functions are exported. No Conan packages or
additional third-party libraries are needed to consume it.

## Packaging

The adapter is shipped as a `trusttunnel-client-linux-<version>-<arch>.zip` SDK artifact:

```text
trusttunnel-client-linux-<version>-<arch>/
├── include/trusttunnel/trusttunnel.h
├── lib/libtrusttunnel.so
├── lib/cmake/TrustTunnelClientLinux/TrustTunnelClientLinuxConfig.cmake
└── LICENSE
```

Build and verify it with `scripts/build_and_package.sh` and `scripts/verify_package.sh`. The CI
workflow (`.github/workflows/deploy-linux.yml`) uploads the zip as an artifact and, on the
internal repository, publishes it to the GitHub Packages Maven layout under
`com.adguard.trusttunnel:trusttunnel-client-linux`.
