# TrustTunnel Linux Adapter

Easy wrapper for the TrustTunnel VPN API on Linux: a static C library with two operations,
`start` (takes a TOML configuration) and `stop`, mirroring the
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

- `/dev/net/tun` access and `CAP_NET_ADMIN` to create and configure the tunnel device, `CAP_NET_RAW` for ICMP, and `CAP_NET_BIND_SERVICE` to bind SOCKS listeners below port 1024;
- the TOML configuration is the same as the CLI client's (`trusttunnel_client.toml`).

## Building

```sh
cmake -S . -B cmake-build-relwithdebinfo -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build cmake-build-relwithdebinfo --target trusttunnel_linux
```

The D-Bus daemon is optional and requires `libsystemd` (found through `pkg-config`):

```sh
cmake --build cmake-build-relwithdebinfo --target trusttunneld
```

Tests live in `test/` and run through `ctest`. Test binaries are excluded from the default build
(`EXCLUDE_FROM_ALL`), so build the `tests` target explicitly before running them:

```sh
cmake --build cmake-build-relwithdebinfo --target tests
ctest --test-dir cmake-build-relwithdebinfo -R 'TrusttunnelCapiTest|VpnControllerTest|DaemonConfigSanitizeTest|DaemonConfigLimitTest|EventBridgeTest'
```

The daemon smoke tests need `busctl` and `dbus-run-session`. The first one runs on a private
session bus, where the daemon skips Polkit by design:

```sh
./test/smoke_daemon.sh cmake-build-relwithdebinfo/trusttunneld
```

The second one points `DBUS_SYSTEM_BUS_ADDRESS` at a private bus, runs the daemon with
`--system` and talks to the fake authority from `test/fake_polkit`. It covers five scenarios:
allow, deny, an authority error, a second request rejected while the first waits for a verdict, and
the reply to the parked request at shutdown. The fake authority is built together with the test
binaries by `--target tests`:

```sh
./test/smoke_polkit.sh cmake-build-relwithdebinfo/trusttunneld cmake-build-relwithdebinfo/fake_polkit
```

## D-Bus daemon

`trusttunneld` exposes the adapter over D-Bus so a GUI can start and stop the VPN:

| Method | Arguments | Effect |
| --- | --- | --- |
| `Start` | `s toml_config` | Validate and start a session |
| `Stop` | | Stop the current session |
| `GetState` | | Returns the last session state (`i`) |

Signals: `StateChanged(i)` is broadcast; `ConnectionInfo(s)` is unicast to the unique bus name
that issued `Start`, and a client that subscribes after `Start` receives no telemetry.

Errors are named D-Bus errors: `com.adguard.TrustTunnel.Error.InvalidConfig`, `.AccessDenied`,
`.AlreadyRunning`, `.NotRunning`, `.Failed`. Oversized configurations (above 4 MiB) and
unreadable arguments are rejected with the standard `org.freedesktop.DBus.Error.InvalidArgs`
before parsing. If the Polkit authority itself fails, its error is forwarded unchanged, e.g.
`org.freedesktop.PolicyKit1.Error.Failed` or `org.freedesktop.DBus.Error.ServiceUnknown` when
`polkitd` is not running.

On the system bus `Start` and `Stop` require the Polkit action
`com.adguard.TrustTunnel.vpn.control`; root callers bypass it. `GetState` is exempt from Polkit
and is readable by any local user. Any caller may stop an active
session (`allow_active=yes` in the policy), so a desktop user can tear down another user's VPN.
The same policy means any logged-in user on the active session can start a VPN with an arbitrary
(sanitizer-restricted) configuration and thereby change the system DNS — that is the intended
desktop behaviour, but it is also the threat model: the daemon is not a boundary between local
users.

**Trusted configuration boundary.** Polkit is the authorization gate: a caller that is not
authorized never reaches the configuration. Once a caller passes Polkit, most of the supplied
configuration is treated as trusted for the root daemon — fields such as
`[listener.socks] address` or `bound_if` are not rewritten, so an authorized desktop user can,
for example, expose a SOCKS proxy on a non-loopback address. The exception is the fields that let
a caller steer root-owned filesystem paths or system-level primitives; the daemon strips them from
every configuration that reaches the client:

- `ssl_session_cache_path` — the daemon writes session-cache files through this path;
- `log_file_path` — declared by the library but not read from TOML yet; stripped as defence in
  depth so enabling it later cannot reopen the hole;
- `[listener.tun] netns`, `[listener.tun] use_existing` — network namespace and pre-existing
  interface selection.

`[listener.tun] device_name` is not stripped, but a non-empty value is validated against the
allowlist `[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}` (at most 15 characters, not starting with `-` or `.`);
a document with an invalid name is rejected with `InvalidConfig` before it reaches the client.
An empty value is kept and lets the kernel pick the interface name.

`[listener.socks] address` is not restricted by port: an authorized caller may bind a privileged
port below 1024, because the daemon runs with `CAP_NET_BIND_SERVICE`.

Polkit authorization runs first; the sanitizer runs afterwards. Any removal rebuilds the document,
so comments and original formatting are lost.
`ProtectSystem=strict` in the unit file is an additional isolation layer, not the only protection
— the sanitizer removes the paths itself. The daemon also rejects configurations larger than
4 MiB and empty ones.

The `loglevel` field of the supplied configuration changes the logging level of the whole
daemon process. Run it under a dedicated user with the minimal capabilities in the unit file if
the remaining trust level is not acceptable.

**Stopping during a long connect.** Blocking `Start`/`Stop` run on the worker thread, and the
daemon waits for them on shutdown. The unit sets `TimeoutStopSec=150` so systemd gives a connect
time-out room before SIGKILL; if that limit is nevertheless hit while the library is connecting,
the system DNS may already have been changed and will not be rolled back. DNS is configured
per-link through `resolvectl`; when the TUN interface disappears, systemd-resolved normally drops
the link and its DNS settings on its own, and `resolvectl revert <link>` does it manually if needed.

**Activating the daemon.** Install the package, then:

```sh
systemctl daemon-reload
systemctl reload polkit   # or: systemctl restart polkit, on systems without a reload action
systemctl enable --now trusttunneld
```

Only one `Start`/`Stop` request is processed at a time. A request that arrives while another one is
still waiting for a Polkit verdict or is running is answered with
`com.adguard.TrustTunnel.Error.Failed` and the message
`Another Start/Stop request is already in progress`. A request still waiting for a verdict when the
daemon shuts down is answered with `The daemon is shutting down`.

`ExecStart` in the generated unit points at the binary directory chosen at configure time.

The installed resources are:

- `lib/systemd/system/trusttunneld.service` — `Type=dbus`, `CAP_NET_ADMIN`/`CAP_NET_BIND_SERVICE`/`CAP_NET_RAW`;
- `share/dbus-1/system.d/com.adguard.TrustTunnel.conf`;
- `share/dbus-1/interfaces/com.adguard.TrustTunnel.xml`;
- `share/polkit-1/actions/com.adguard.TrustTunnel.policy`.

## Consuming the installed package

```cmake
find_package(TrustTunnelClientLinux REQUIRED)
target_link_libraries(myapp PRIVATE TrustTunnelClientLinux::trusttunnel)
```

The package installs `libtrusttunnel.a`, `include/trusttunnel/trusttunnel.h`, and a generated
`TrustTunnelClientLinuxConfig.cmake` under the CMake config directory for the target library
directory (`lib/cmake/...`, or `lib64/cmake/...` on distributions that default to `lib64`).

The library is static because its Conan dependencies are built without `-fPIC`; link it into
your executable and provide those transitive dependencies (Thread, libevent,
nghttp2, dns-libs, OpenSSL, and so on).
