# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Added an opt-in macOS system extension mode to the CLI: `--sysext
  install|start|stop|status|uninstall` stages a host app into `/Applications`
  and drives a `NEPacketTunnelProvider`-based system extension running the
  TrustTunnel core, instead of a locally owned `utun` device.
- Added the Linux adapter SDK packaging: `platform/linux/scripts/build_and_package.sh` produces a self-contained `trusttunnel-client-linux-<version>-<arch>.zip` archive containing `libtrusttunnel.so` (all transitive dependencies and `libc++` linked in, only the four C API functions exported), `scripts/verify_package.sh` verifies its layout, exported symbols, dynamic dependencies, and a pure-C consumer, and the `Deploy Linux library` workflow builds and uploads it.

### Changed

### Deprecated

### Removed

### Fixed

- Fixed a crash (use-after-free) after a TLS socket with pending output was closed. Also, a TLS socket no longer reports each sent byte two times.

### Security

## [1.3.2-rc.5] - 2026-12-24

### Fixed

- Applying a subscription for the first time now fills the endpoint `name` and `dns_upstreams` from the subscription response when they are not already set; later refreshes keep local values, so subscription-only servers created through the platform adapters get the name and DNS servers returned by the subscription while preserving user edits.

## [1.3.2-rc.4] - 2026-12-23

### Added

- Added the Linux platform adapter C API library (`libtrusttunnel.a`, `include/trusttunnel/trusttunnel.h`) with `start`/`stop` and `start_ex`/`stop_ex` operations, VPN state callbacks, and JSON connection-info events.

### Changed

- `dns-libs` is updated to the version with `libevent` 2.1.13.
- `libevent` is updated from `2.1.11` to `2.1.13`.
- `native_libs_common` is updated from `8.2.3` to `8.2.5`.
- `zlib` is updated from `1.3.1` to `1.4`.

## [1.3.2-rc.3] - 2026-12-14

### Changed

- `nghttp2` is updated from `1.56.0` to `1.71.0`, which fixes CVE-2024-28182 (HTTP/2 CONTINUATION flood).
- The Conan package no longer contains the `vpnlibs_trusttunnel` library by default, so a build of the package does not
  need Rust. Set the new `with_trusttunnel` option to `True` to get the library. The headers are always in the package.
- The subscription fetch API in the platform adapters now reports a stable machine-readable failure code (see [Subscription error codes](platform/README.md#subscription-error-codes)) alongside the diagnostic, instead of collapsing every failure into `null`; the platform adapters surface the code through their subscription fetch APIs. The subscription fetch APIs for all platform adapters changed incompatibly. Subscription-only `[endpoint.subscription]` configurations are now accepted by `--refresh`, deep-link export and the setup wizard.

### Security

- Updated the bundled Brotli to 1.2.1 to fix a memory-safety vulnerability.

## [1.3.2-rc.2] - 2026-12-09

### Fixed

- Fixed the Linux console client link failure because the C code of Rust dependencies was compiled with UBSan checks.

## [1.3.2-rc.1] - 2026-12-09

### Added

- Subscription URL support: the `[endpoint.subscription]` config table, subscription URL import in the setup wizard, `trusttunnel_client --refresh`, the `SIGHUP` config reload on Linux and macOS, the subscription URL round-trip in deep-links, and the subscription fetch API in the platform adapters.

### Changed

- The library now uses 3 parallel HTTP/2 sessions with up to 8 connections on each by default (previously 8 sessions and 5 connections); `VpnEndpoint::http2_sessions_num` sets the maximum number of parallel HTTP/2 sessions with the endpoint (ignored for HTTP/3).

### Fixed

- Fixed a use-after-free in the macOS DNS settings manager: a `SystemConfiguration` callback that was already scheduled could run after the manager was destroyed.
- A TLS ClientHello split across two TLS records (for example by the anti-DPI "Split TLS record in the middle of SNI" mode) is now reassembled before parsing, so the SNI scanner finds the domain instead of giving up.
- Fixed the HTTP/3 handoff discarding server datagrams as coming from anunknown path, which prevented the QUIC handshake from completing after a valid Retry.
- TCP early ACK for exclusions (`VpnSettings::exclusions_tcp_early_ack_enabled`) now applies to IPv4 destinations only. Before, a connection to an IPv6 destination got a successful connect result and then stalled if the endpoint had no IPv6, so the application did not fall back to IPv4.
- A connection no longer stalls if the library moves it to another upstream after it reads the first data (for example, after the TLS ClientHello) and that upstream reports an error. Now the client side of the connection is closed.
- The HTTP/2 upstream no longer leaks an SSL object when the connection to the endpoint fails at once.

## [1.3.0] - 2026-11-19

### Changed

- Added the setup wizard to the main client binary as
  `trusttunnel_client --setup-wizard` and removed the standalone setup wizard
  binary. Wizard options are unchanged.

## [1.3.0-rc.4] - 2026-11-18

### Added

- Deep links now carry the `tls_profile` setting, so a server exported with
  a non-default TLS fingerprint imports with the same profile. The field is
  omitted for the default `chrome` profile, the deprecated `default` alias
  becomes `boringssl`, and an unknown value fails import and export.
- `VpnRelay.tls_profile`: the TLS ClientHello profile for every connection
  through the relay. When the client connects or pings through a relay, this
  profile replaces the endpoint `tls_profile`. A zero-initialized relay keeps
  the default `VPN_TLS_PROFILE_CHROME`. The TrustTunnel client gives its
  relays the profile of the location, as before.

### Changed

- The `firefox` TLS profile now mimics the current Firefox ClientHello (Firefox 159, November 2026): it no longer offers the `ECDHE-ECDSA-AES128/256-SHA` cipher suites or the FFDHE groups, and it sends three key shares, including `secp256r1`. Updated `native_libs_common` to 8.2.1 and `dns-libs` to 2.11.0-alpha.2.

### Fixed

- Fixed connections being routed back through the fake upstream instead of the
  default upstream for the VPN mode when the destination domain could not be
  determined from the first packet and `exclusions_tcp_early_ack_enabled` was
  enabled.
- A tunnel through a relay now uses the relay `tls_client_random`,
  `tls_client_random_mask` and `tls_client_random_auth_key`, as a ping
  through the relay already did. Before, it kept the endpoint values, so the
  relay saw a different ClientHello for the ping and for the tunnel.

## [1.3.0-rc.3] - 2026-11-12

### Changed

- Raised the minimum supported macOS version to 12.0 because Xcode 27 cannot
  build for older deployment targets.
- Raised the minimum supported iOS version to 15.0 because the libc++ of Xcode 27 cannot build for older deployment targets.
- On MIPS and MIPSel, the client now uses the mimalloc allocator.
- The `chrome` and `chrome_canary` TLS profiles now mimic the current Chrome ClientHello (November 2026): they send the `trust_anchors` extension and GREASE in `signature_algorithms`, and `chrome_canary` no longer sends `server_padding`. Updated `native_libs_common` to 8.2.0 and `dns-libs` to 2.11.0-alpha.1-3-g3d6359be.
- The `[endpoint].tls_profile` setting now accepts `boringssl` for the profile that sends the linked TLS library's own ClientHello instead of impersonating a browser; `default` keeps working as a deprecated alias, and the `VpnTlsProfile` enumeration member `VPN_TLS_PROFILE_DEFAULT` is renamed to `VPN_TLS_PROFILE_BORINGSSL_DEFAULT`. The enumeration now also follows the order of `ag::tls::TlsClientProfile`, which renumbers its values.

### Fixed

- Report a fatal `VPN_EC_AUTH_REQUIRED`,
  `VPN_EC_CERTIFICATE_VERIFICATION_FAILED`, or
  `VPN_EC_CERTIFICATE_NOT_YET_VALID` error in `VPN_EVENT_STATE_CHANGED`
  when it aborts a session after the initial connect. Previously such
  errors were lost for the `CONNECTED`, `WAITING_RECOVERY`,
  `RECOVERING`, and `WAITING_FOR_NETWORK` states, and applications
  received `VPN_SS_DISCONNECTED` with an empty `VpnError`.
- Fixed the HTTP/3 upstream storing pointers to already destroyed strings in
  `VpnError`, which made the reported disconnect error text point to freed
  memory; the QUIC error code and the `input()` error are now logged at `INFO`
  instead of being reported in the error text.
- The HTTP/3 upstream no longer writes the proxy credentials of a CONNECT
  request to the debug log, an idle UDP socket now reports a timeout once per
  timeout period instead of on every timer tick, and the debug messages at the
  start of a TLS or QUIC handshake now show the TLS profile and the socket id.
- Fixed event loop finalization: task finalizers are no longer called while holding the loop lock, tasks submitted during finalization are finalized immediately, and deferred tasks are destroyed before finalization is published.

## [1.3.0-rc.2] - 2026-10-21

### Added

- Added deep-link encoding to the platform adapters: Android `DeepLink.encode`, Apple
  `TrustTunnelDeepLink.encodeDeeplink:error:`, and Windows `trusttunnel_encode_deeplink`
  now wrap `trusttunnel_deeplink_encode`, converting an `[endpoint]` TOML section into a
  `tt://` deep-link URI.

### Fixed

- Propagate destination closes of idle SOCKS5 connections to the client immediately instead of
  waiting for new client data, which previously made clients reuse zombie connections and lose
  requests written into them
- Fixed a deadlock between `vpn_listen()`/`vpn_get_socks_listener_address()` and VPN event handlers: synchronous dispatch now releases the caller's lock while waiting.

## [1.3.0-rc.1] - 2026-10-15

### Added

- Added `client_random_auth_key` configuration parameter. When set, part of the TLS `client_random` is derived from this key, the SNI, and other random bytes using the HKDF-SHA256 + AES-128 algorithm, and fed to `SSL_set_custom_client_random`. This allows TLS authentication via key-derived `client_random`.
- Added the `--export-deeplink` option to the CLI client. It prints the configured endpoint as a `tt://` deep-link, including the server name and DNS upstreams, so the endpoint can be imported into other TrustTunnel clients. The server name can be overridden with `--name`. The certificate is embedded only when it cannot be verified with the system certificate store. The endpoint `name` is now preserved by the setup wizard as well.
- Added the `chrome_canary` value for the `[endpoint].tls_profile` setting, which mimics the Chrome Canary TLS ClientHello.
- Added an option to fall into recovery in case of a failed initial connection for `TrustTunnelClient` and platform adapters.
- New Apple-only `VPN_EVENT_CHECK_LOCAL_NETWORK_PERMISSION` event, raised when the process may be missing the Local
  Network permission. This is required if we need to query a DNS resolver on the local network: either because it was
  configured by the user, or because it was determined as the "system" resolver, and we need to resolve an exclusion
  host. The application should guide the user through the permission process.

### Fixed

- A TUN device that fails unrecoverably (for example `EBADFD` after the
  descriptor is lost) no longer spins the event loop: the read event is removed
  instead of being left armed on a descriptor that reports itself readable
  forever, which produced one error log line per iteration at roughly 20 MB/s.

## [1.3.0-beta.1] - 2026-09-29

### Added

- Configurable TLS ClientHello fingerprint per endpoint via the `[endpoint].tls_profile`
  setting (`chrome`, `safari`, `firefox`, `okhttp`, `openssl`, `default`). Defaults to
  `chrome`, preserving the previous behavior.
- Introduce windows platform adapter
- Added pipe client authentication for the Windows adapter.

### Changed

- Improved Windows adapter stability.
- Migrated TLS ClientHello construction (`make_ssl`) to the shared NativeLibsCommon
  `ag::tls::make_ssl` implementation.

### Fixed

- Fixed a crash in the location pinger when an in-progress HTTP/3 ping connection is torn down while the network is unavailable.

## [1.1.11] - 2026-10-07

### Added

- A way for the application to communicate the reason for certificate verification failure
  and a new VPN error code for "endpoint certificate is not yet valid". The intention is to
  help the application to identify and warn the user of a possibly incorrectly set wall clock.
    - See `ag::VpnVerifyCertificateResult`, `ag::VpnErrorCode::VPN_EC_CERTIFICATE_NOT_YET_VALID`.

## [1.1.5] - 2026-09-02

### Added

- Add new settings to `VpnSettings` for controlling site exclusion behavior:
    - `exclusions_tcp_early_ack_enabled` (default: `false`): when enabled, all TCP connections to scannable
      ports are initially routed through a fake upstream to read the TLS SNI before making any real connection.
      This ensures site exclusions work correctly when a secure DNS resolver is configured outside of
      AdGuard VPN or when the exclusion list contains wildcard entries (e.g. `*.example.com`).
    - `exclusions_preresolve_enabled` (default: `true`): controls whether DNS-resolvable exclusions are
      pre-resolved in the background after the exclusion list is updated.
    - `exclusions_preresolve_max_queries` (default: `50`): limits the number of domains pre-resolved.
      Setting this to `0` uses the default value.
    Default values for all three settings are available via `vpn_get_default_settings()`.
- An alternative route for DNS queries for excluded domains, selected with `VpnListenerConfig::dns_alt_exclusions_route`.
- File logging and logs exporting for apple and android platform adapters. See `VpnManager.exportLogs()` and `VpnService.exportLogs`.
- Add `exclusions_scannable_ports` setting to `VpnSettings` and the TrustTunnel CLI/Rust wizard to configure the list of ports considered scannable for domain extraction and exclusion matching.
  Supports comma-separated ports and ranges, e.g. `443,80,8080:8090,853`. The default list remains `443,80,8080,8008,853`.
- Added log export functionality to Android and Apple adapters.
- ***Breaking change***: New config parameter `ag::VpnUpstreamSessionRecoverySettings::attempts`.
  Previously, the client would try to recover indefinitely. Now it will give up and raise `VPN_SS_DISCONNECTED`
  with `VPN_EC_LOCATION_UNAVAILABLE` after the specified number of unsuccessful attempts. The default is chosen so
  that, assuming other recovery settings are at their default values, the total time spent in recovery is ~1 minute.
- C API `vpn_linux_tunnel_get_fd()` to get the file descriptor of the Linux TUN device.
- Ownership-tracked process-wide tunnel state to fail closed when an outgoing socket cannot be protected from VPN routing while any tunnel is active.

### Changed

- `trusttunnel_client` config now supports `exclusions_tcp_early_ack_enabled`,
  `exclusions_preresolve_enabled`, and `exclusions_preresolve_max_queries` as top-level keys in
  `trusttunnel_client.toml`; absent values fall back to the defaults from `vpn_get_default_settings()`.
- Default MTU value increased from 1280 to 1350 to avoid possible QUIC fragmentation.
- QUIC/HTTP3 implementation replaced: quiche → ngtcp2/nghttp3 via `native-libs-common/http/http3`. Removed dependency from quiche.
- Fixed outbound interface selection on dual-stack Windows hosts (AG-56159).
- Update dns-libs to 2.10.1

### Fixed

- Respect log level from config for apple and android adapters.
- Fixed console client versioning.
- Apple adapter: install connect-on-demand (killswitch) rules only after successful connection.
- HTTP/3 upstream: close the session when `input()` fails instead of only logging the error.
- HTTP/3 upstream: cancel the pending health check after the read loop, so that the health check response, which is delivered from inside `input()`, is not mistaken for an unknown stream.
- Fixed a use-after-free crash when the QUIC connection from the location ping is discarded after the pinger is destroyed (e.g. when multiple endpoint addresses are available and only one connection is selected).

### Security

- Introduced and fixed the endpoint TLS certificate never being verified on HTTP/3 (QUIC) connections. The issue was present after 1.1.5-beta.7 and before 1.1.5-rc.2.

## [1.1.4] - 2026-05-22

### Added

- Linux C API wrappers vpn_linux_tunnel_create and vpn_linux_tunnel_destroy

### Changed

- Opt-in Linux package build mode for exporting WIN_EXPORT symbols in C API builds without affecting default Linux builds

## [1.1.3] - 2026-05-08

### Added

- Added C++ ring buffer implementation for use in Flutter Client

### Changed

- Improved network change detection under Linux

### Fixed

- Fixed link-local IPv6 system DNS server detection under macOS

## [1.0.63] - 2026-05-04

### Added

- Add `tcp_recv_buf_size` and `tcp_send_buf_size` options to `[listener.tun]` section.
            These allow tuning TCP window and send buffer sizes per connection.
            Default (0) uses optimized compile-time values (256 KB each). Adjust only for
            constrained environments or specific network conditions.
- Add periodic heap trimming to reduce RSS after traffic bursts.
            Frees fragmented heap pages back to the OS, preventing memory growth over long sessions.

## [1.0.62] - 2026-04-30

### Added

- Improve control over TUN device configuration.
    - Add `device_name` field that controls the TUN interface name on Linux, the requested `utun<N>` unit on macOS,
      and the Wintun adapter name on Windows.
    - Add `use_existing` boolean field that allows opening an existing TUN device specified by `device_name`. Linux only.
    - Correctly handle `included_routes = []` and skip route/rule setup and cleanup in this case
      (except DNS routes controlled by `change_system_dns`).
    - Remove the Windows-specific `adapter_name` configuration field; Windows adapter naming is now configured via
      `device_name`.

## [1.0.56] - 2026-04-28

### Added

- Add wildcard port syntax (`*:port`) to `VpnSettings::exclusions`.
            Any connection to the specified port is matched regardless of the destination address.

## [1.0.49] - 2026-04-09

### Fixed

- Protect service socket for DNS query forwarding with securely generated password #62

## [1.0.45] - 2026-04-07

### Added

- Support importing DNS upstreams and server name from deep-link.
            The `dns_upstreams` field is moved to `[endpoint]` section.
            For backward compatibility, `dns_upstreams` in the root config section is still supported for old configs.

## [1.0.18] - 2026-03-04

### Changed

- Added support for updated `tt://?` deep-link format.

## [1.0.9] - 2026-02-25

### Added

- Support [deep-link](https://github.com/TrustTunnel/TrustTunnel/blob/master/DEEP_LINK.md) config import.
    - Add `--deeplink` flag to setup_wizard non-interactive mode.
    - Add an interactive menu option to import config from a deep-link.

## [1.0.6] - 2026-02-18

### Added

- Support hostnames in endpoint addresses. Hostnames are resolved via DNS at connect time,
            producing multiple endpoints for each resolved IP address.

## [1.0.3] - 2026-02-17

### Added

- Add `custom_sni` field to the endpoint configuration.
  This allows specifying the TLS SNI value separately from the hostname, replacing the
  pipe (`|`) syntax in the `hostname` field. The old syntax is still supported for backward compatibility,
  but using both simultaneously is now an error.

## [0.99.118] - 2026-02-13

### Added

- Add a new error code, `VPN_EC_CERTIFICATE_VERIFICATION_FAILED`, indicating that an endpoint's certificate
            could not be verified. This is a recoverable error which may be handled by re-requesting information from
            the backend and reconnecting, similar to codes `VPN_EC_AUTH_REQUIRED` and `VPN_EC_LOCATION_UNAVAILABLE`.

## [0.99.108] - 2026-02-05

### Fixed

- Fixed segfault when running on FreshTomato-RT-AC66U MIPS firmware

## [0.99.104] - 2026-02-03

### Added

- Add GPG signing for TrustTunnel executables.

## [0.99.102] - 2026-02-01

### Added

- Add functions to get default VPN settings and free allocated resources.
    - See `vpn_get_default_settings` and `vpn_free_default_settings`.

### Changed

- Post-quantum cryptography is now enabled by default

## [0.99.96] - 2026-01-27

### Fixed

- [Windows] Fixed certificate validation failing with `WCRYPT_E_POLICY_STATUS` error.

## [0.99.93] - 2026-01-23

### Fixed

- Fixed setup_wizard architecture in Linux builds #5

## [0.99.92] - 2026-01-22

### Added

- Added prebuilt trusttunnel_client binaries for Windows

## [0.99.63] - 2025-12-16

### Added

- Add option to allow inbound connections to the specified UDP/TCP ports when
  `ag::VpnWinTunnelSettings::block_untunneled` is enabled.
    - See `ag::VpnWinTunnelSettings::block_untunneled_exclude_ports`.

## [0.95.31] - 2025-06-27

### Added

- IPv6 support must now be explicitly specified on each `VpnEndpoint`. Previously, the library assumed
  that all endpoints in a location have IPv6 support if any of the endpoints in a location had an IPv6 address.
    - See `VpnEndpoint::has_ipv6`.

## [0.94.7] - 2024-12-24

### Added

- Add an option to use a post-quantum group for key exchange in TLS handshakes.
    - See `vpn_post_quantum_group_set_enabled`.

## [0.93.28] - 2024-09-24

### Changed

- Handler profiling is now disabled by default.

## [0.93.18] - 2024-09-17

### Added

- Add an option to profile VPN handler execution: if enabled, a warning will be written to the log
  whenever a handler call is taking too long. Profiling is enabled by default. Applications might want to disable
  it when running in production.
    - See `ag::vpn_handler_profiling_set_enabled`.

## [0.92.182] - 2024-02-19

### Added

- The library now notify an application with information about connection. This event contain info
about source ip, destination (ip, domain or both), transport protocol and action (bypass/tunnel).
For this purpose, new event `VPN_EVENT_CONNECTION_INFO` was introduced in `VpnEvent`.

## [0.92.115] - 2023-10-03

### Changed

- Added a new `VpnConnectAction`: `VPN_CA_REJECT`.

## [0.92.107] - 2023-09-22

### Changed

- Added `VpnConnectedInfo::relay_address`.

## [0.92.100] - 2023-09-19

### Changed

- Added `VpnEndpoint::remote_id`. See the field's doc for details.

## [0.92.94] - 2023-09-13

### Changed

- Changes in pinging behaviour.
    - See the updated doc comments for the fields of `LocationsPingerInfo` and `PingInfo`, `locations_pinger_start`, `ping_start` for details.
    - The pinging timeout is now per connection attempt, NOT for the whole pinging procedure. Applications may need to adjust.

## [0.92.90] - 2023-09-08

### Changed

- Changes in pinging and locations API.
    - Removed `VpnUpstreamConfig::relay_addresses` and `LocationsPingerInfo::relay_address`.
    - Added `VpnLocation::relay_addresses`.
    - When a `VpnLocation` is used as part of a `VpnUpstreamConfig`, its relay addresses shall be used
      exactly in the same manner as `VpnUpstreamConfig::relay_addresses` were used before.
    - The documentation for `ag::locations_pinger_start` has been updated to include a note about how
      the location's relay addresses are used by the pinger.

## [0.92.88] - 2023-09-06

### Added

- Support connecting to endpoints through a set of SNI proxies.
    - `VpnUpstreamConfig::relay_addresses` can now be specified when connecting to a location.
      The client shall try using one of the relay addresses to connect to an endpoint if it's unavailable
      on its normal address. The client shall automatically disqualify relay addresses that don't work.
    - `LocationsPingerInfo::relay_address` can now be specified when pinging a location. The pinger shall try
      to use it if an endpoint is unavailable on its normal address. `PingResult::through_relay` will be
      non-zero if the relay is used. The application should try pinging with a different relay address if
      there are pinging errors through the relay.
    - `LocationsPinger` will now send ClientHello/QUIC Initial to "ping" the endpoints.
    - `LocationsPinger::anti_dpi` can now be specified to enable or disable anti-DPI measures during pinging.

## [0.92.74] - 2023-08-14

### Added

- The library now notifies an application about the amount of traffic passed through
  connections that have been routed through an endpoint.
  For this purpose, two events were introduced in `VpnEvent`:
    - `VPN_EVENT_TUNNEL_CONNECTION_STATS` - raised only for connections that have been routed through
    an endpoint,
    - `VPN_EVENT_TUNNEL_CONNECTION_CLOSED` - raised for any user connection.

## [0.92.46] - 2023-06-20

### Added

- The library now accepts CIDR range in exclusion list.

## [0.92.28] - 2023-04-19

### Changed

- Removed `vpn_network_manager_update_tun_interface_dns()` as redundant.

## [0.92.23] - 2023-04-07

### Changed

- The library now accepts a list of DNS upstreams instead of a single one.
    - `dns_upsteam` field of `VpnListenerConfig` renamed to `dns_upsteams`.
    - `dns_upsteam` field removed from `VpnDnsUpstreamUnavailableEvent`.

## [0.92.11] - 2023-03-07

### Added

- `h3://` scheme is now allowed for DNS upstream.

## [0.91.88] - 2023-02-14

### Changed

- DNS queries are now routed according to VPN settings. I.e., queries with domains
  matching exclusions are routed directly to the target resolver in the general mode,
  but queries not matching exclusions are routed through the endpoint. To do it correctly
  the library needs to know the system (see `dns_manager_set_tunnel_interface_servers()`)
  and TUN interface DNS servers (see `vpn_network_manager_update_tun_interface_dns()`).
- The library now has one centralized point for setting the outbound network
  interface for I/O operations - `vpn_network_manager_set_outbound_interface()`.
    - [Windows] Use the method above instead of the removed `vpn_win_set_bound_if()`.

## [0.91.82] - 2023-01-19

### Fixed

- Introduced an error code indicating that no connection attempts left
  after initial connect() call `VPN_EC_INITIAL_CONNECT_FAILED`.

## [0.91.45] - 2022-11-09

### Changed

- `Location unavailable` semantics:
    - It is now considered as a fatal error, i.e. the client goes in the disconnected state.
    It is up to application to refresh a location data and restart the client.
    - It is now raised only after the client receives the abandon command.
    It is up to application to detect infinite recovery loop in case there are some
    connectivity issues.
- [Windows] `vpn_abandon_endpoint()` now takes an endpoint as a parameter

## [0.91.20] - 2022-10-18

### Changed

- [Windows] Calling `vpn_win_set_bound_if()` now turns off the socket protection instead of
  detecting an active network interface by itself. It's up to the application to call the new method
  `vpn_win_detect_active_if()` and pass its result to `vpn_win_set_bound_if()` to activate the socket
  protection.

## [0.91.10] - 2022-10-07

### Added

- Added Wintun support. Dll downloaded from www.wintun.net is needed for standalone_client to run under Windows.

## [0.90.15] - 2022-08-17

### Added

- Route QUIC connections according to the VPN mode instead of always dropping or redirecting them

## [0.90.13] - 2022-08-05

### Fixed

- Fix leaks and memory bugs in `tls_serialize_cert_chain`, `tls_free_serialized_chain`. Add tests.

## [0.90.12] - 2022-08-04

### Fixed

- Change signature of some exported functions to be more consistent with the rest and simpler for C# bindings.

## [0.90.6] - 2022-08-03

### Fixed

- Fix version increment script.

## [0.90.4] - 2022-08-02

### Added

- VpnLibs is now open-source.

[Unreleased]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.3.2-rc.5...HEAD
[1.3.2-rc.5]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.3.2-rc.4...v1.3.2-rc.5
[1.3.2-rc.4]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.3.2-rc.3...v1.3.2-rc.4
[1.3.2-rc.3]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.3.2-rc.2...v1.3.2-rc.3
[1.3.2-rc.2]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.3.2-rc.1...v1.3.2-rc.2
[1.3.2-rc.1]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.3.0...v1.3.2-rc.1
[1.3.0]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.3.0-rc.4...v1.3.0
[1.3.0-rc.4]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.3.0-rc.3...v1.3.0-rc.4
[1.3.0-rc.3]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.3.0-rc.2...v1.3.0-rc.3
[1.3.0-rc.2]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.3.0-rc.1...v1.3.0-rc.2
[1.3.0-rc.1]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.3.0-beta.1...v1.3.0-rc.1
[1.3.0-beta.1]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.1.5...v1.3.0-beta.1
[1.1.5]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.1.4...v1.1.5
[1.1.4]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.1.3...v1.1.4
[1.0.63]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.0.62...v1.0.63
[1.0.62]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.0.56...v1.0.62
[1.0.56]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.0.49...v1.0.56
[1.0.49]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.0.45...v1.0.49
[1.0.45]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.0.18...v1.0.45
[1.0.18]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.0.9...v1.0.18
[1.0.9]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.0.6...v1.0.9
[1.0.6]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v1.0.3...v1.0.6
[1.0.3]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.99.118...v1.0.3
[0.99.118]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.99.108...v0.99.118
[0.99.108]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.99.104...v0.99.108
[0.99.104]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.99.102...v0.99.104
[0.99.102]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.99.96...v0.99.102
[0.99.96]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.99.93...v0.99.96
[0.99.93]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.99.92...v0.99.93
[0.99.92]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.99.63...v0.99.92
[0.99.63]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.95.31...v0.99.63
[0.95.31]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.94.7...v0.95.31
[0.94.7]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.93.28...v0.94.7
[0.93.28]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.93.18...v0.93.28
[0.93.18]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.92.182...v0.93.18
[0.92.182]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.92.115...v0.92.182
[0.92.115]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.92.107...v0.92.115
[0.92.107]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.92.100...v0.92.107
[0.92.100]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.92.94...v0.92.100
[0.92.94]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.92.90...v0.92.94
[0.92.90]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.92.88...v0.92.90
[0.92.88]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.92.74...v0.92.88
[0.92.74]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.92.46...v0.92.74
[0.92.46]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.92.28...v0.92.46
[0.92.28]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.92.23...v0.92.28
[0.92.23]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.92.11...v0.92.23
[0.92.11]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.91.88...v0.92.11
[0.91.88]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.91.82...v0.91.88
[0.91.82]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.91.45...v0.91.82
[0.91.45]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.91.20...v0.91.45
[0.91.20]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.91.10...v0.91.20
[0.91.10]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.90.15...v0.91.10
[0.90.15]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.90.13...v0.90.15
[0.90.13]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.90.12...v0.90.13
[0.90.12]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.90.6...v0.90.12
[0.90.6]: https://github.com/TrustTunnel/TrustTunnelClient/compare/v0.90.4...v0.90.6
[0.90.4]: https://github.com/TrustTunnel/TrustTunnelClient/releases/tag/v0.90.4
