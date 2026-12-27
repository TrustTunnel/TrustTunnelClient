# <p align="center">TrustTunnel CLI Client</p>

Here you can find the adapters for Android, Apple, Linux and Windows.

These adapters are designed to help integrate TrustTunnel Client Libraries into applications written in a native platform code.

For example, these adapters are used in a [Flutter-based TrustTunnel GUI client](https://github.com/TrustTunnel/TrustTunnelFlutterClient)

In a `testapp` directory you can find a simple Flutter application that demonstrates the adapters could be integrated.

## Endpoint TLS profile

Adapters pass the same TOML configuration as the CLI client, so the TLS ClientHello fingerprint of an endpoint is selected with `[endpoint].tls_profile` (string, `chrome` by default):

| Value | ClientHello to mimic |
| --- | --- |
| `chrome` | Current Chrome stable (default) |
| `chrome_canary` | Current Chrome Canary; usually the same as `chrome` |
| `safari` | Safari |
| `firefox` | Firefox |
| `okhttp` | OkHttp (Android) |
| `openssl` | OpenSSL defaults |
| `boringssl` | The ClientHello of the linked TLS library, no mimicry (`default` is a deprecated alias) |

The `chrome` and `chrome_canary` profiles track the current browser release, so their ClientHello changes between client releases and a fingerprint is only valid for the release that ships it. `boringssl` is meant for debugging: it does not impersonate a browser, so it stands out to fingerprinting middleboxes.

Adapters that surface this setting to users should use the values above verbatim and pass them through unchanged; an unknown value makes `build_config()` reject the whole configuration.

## Subscription error codes

When a subscription fetch fails, every adapter reports the same stable machine-readable code together with a diagnostic message. Branch on the code; the message keeps the exact cause (for example, the HTTP status) for logs and never contains the subscription URL or credentials. On any failure, the configuration passed in is left unchanged.

| Code | Meaning | Retrying helps |
| --- | --- | --- |
| `no_subscription` | The endpoint has no `[endpoint.subscription]` URL | No |
| `invalid_url` | The subscription URL is not `https` or cannot be parsed | No |
| `invalid_credentials` | The server rejected the credentials embedded in the subscription URL (HTTP 401) | No |
| `subscription_disabled` | The subscription is disabled on the server (HTTP 403) | No |
| `server_error` | The server answered with a status the subscription protocol does not define, or redirected to a non-`https` or too deep target | No |
| `network_error` | The server could not be reached, the TLS handshake failed, or the server failed temporarily (HTTP 5xx) | Yes |
| `invalid_document` | The response is not a valid subscription document: not JSON, missing a required field, or larger than 1 MiB | No |
| `unsupported_version` | The document has a newer version than this client supports; the user should upgrade the app | No |
| `invalid_config` | The endpoint configuration passed in cannot be parsed, or its pinned certificate is invalid | No |
| `internal_error` | An unexpected internal error, such as an invalid argument or a filesystem write failure | No |

The set is a closed contract: adding or renaming a code is a breaking change for every adapter.
