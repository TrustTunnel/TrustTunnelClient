#!/usr/bin/env bash
# Smoke test for trusttunneld on a private session bus.
#
# Starts the daemon under `dbus-run-session` and exercises the D-Bus API:
# GetState, Start with an invalid config (must fail with InvalidConfig), Start with an empty
# config (must fail with InvalidConfig), Start with a loopback SOCKS configuration, Stop, and a
# second Stop (must fail with NotRunning).
#
# Requires no privileges: the endpoint refuses the connection and the SOCKS listener binds
# to an ephemeral loopback port, so the test stays on the D-Bus wiring path.
#
# Usage: ./smoke_daemon.sh /path/to/trusttunneld

set -euo pipefail

BIN="${1:-}"
if [[ -z "$BIN" ]]; then
    echo "Usage: $0 /path/to/trusttunneld" >&2
    exit 2
fi
if [[ ! -x "$BIN" ]]; then
    echo "Error: not an executable: $BIN" >&2
    exit 2
fi
for tool in busctl dbus-run-session; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Error: $tool is required" >&2
        exit 1
    fi
done

VALID_CONFIG='vpn_mode = "general"

[endpoint]
hostname = "localhost"
addresses = ["127.0.0.1:1"]
username = "user"
password = "pass"
upstream_protocol = "http2"

[listener.socks]
address = "127.0.0.1:0"'

BAD_DEVICE_CONFIG='vpn_mode = "general"

[endpoint]
hostname = "localhost"
addresses = ["127.0.0.1:1"]
username = "user"
password = "pass"
upstream_protocol = "http2"

[listener.tun]
device_name = "x;id"'

export TRUSTTUNNELD_BIN="$BIN"
export VALID_CONFIG
export BAD_DEVICE_CONFIG
status=0
dbus-run-session -- bash <<'INNER' || status=$?
    set -u
    bus="busctl --user call com.adguard.TrustTunnel /com/adguard/TrustTunnel com.adguard.TrustTunnel.Vpn1"
    tmpdir="$(mktemp -d)"

    "$TRUSTTUNNELD_BIN" --session > "$tmpdir/daemon.log" 2>&1 &
    pid=$!
    cleanup() {
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
        rm -rf "$tmpdir"
    }
    trap cleanup EXIT

    # Dump the daemon log before exiting: the temporary directory is removed by cleanup
    fail() {
        echo "$1" >&2
        if [[ -f "$tmpdir/daemon.log" ]]; then
            cat "$tmpdir/daemon.log" >&2
        fi
        exit 1
    }

    ready=0
    for _ in $(seq 1 50); do
        if $bus GetState >/dev/null 2>&1; then
            ready=1
            break
        fi
        sleep 0.1
    done
    if [[ "$ready" != 1 ]]; then
        fail "trusttunneld did not acquire the bus name"
    fi

    state=$($bus GetState | awk '{print $2}')
    if [[ "$state" != 0 ]]; then
        fail "GetState returned '$state', expected 0 (DISCONNECTED)"
    fi

    if $bus Start s 'this is [[ not toml' > $tmpdir/invalid.out 2>&1; then
        fail "Start with an invalid config unexpectedly succeeded"
    fi
    # busctl prints the error message, not the error name
    if ! grep -q 'Failed to parse or validate the TOML config' $tmpdir/invalid.out; then
        echo "Start with an invalid config did not report InvalidConfig:" >&2
        cat $tmpdir/invalid.out >&2
        fail "unexpected InvalidConfig reply"
    fi

    if $bus Start s '' > $tmpdir/empty.out 2>&1; then
        fail "Start with an empty config unexpectedly succeeded"
    fi
    if ! grep -q 'The configuration is empty' $tmpdir/empty.out; then
        echo "Start with an empty config did not report the empty configuration:" >&2
        cat $tmpdir/empty.out >&2
        fail "unexpected empty-config reply"
    fi

    if $bus Start s "$BAD_DEVICE_CONFIG" > $tmpdir/bad_device.out 2>&1; then
        fail "Start with an invalid device_name unexpectedly succeeded"
    fi
    if ! grep -q 'Failed to parse or validate the TOML config' $tmpdir/bad_device.out; then
        echo "Start with an invalid device_name did not report InvalidConfig:" >&2
        cat $tmpdir/bad_device.out >&2
        fail "unexpected InvalidConfig reply"
    fi

    if ! $bus Start s "$VALID_CONFIG"; then
        fail "Start with a valid config failed"
    fi

    # The loopback endpoint refuses the connection, so the session ends in DISCONNECTED
    disconnected=0
    for _ in $(seq 1 50); do
        state=$($bus GetState | awk '{print $2}')
        if [[ "$state" == 0 ]]; then
            disconnected=1
            break
        fi
        sleep 0.1
    done
    if [[ "$disconnected" != 1 ]]; then
        fail "GetState did not return to DISCONNECTED after a failed connect"
    fi

    if ! $bus Stop; then
        fail "Stop failed"
    fi
    if $bus Stop > $tmpdir/stop.out 2>&1; then
        fail "The second Stop unexpectedly succeeded"
    fi
    if ! grep -q 'No VPN session is running' $tmpdir/stop.out; then
        echo "The second Stop did not report NotRunning:" >&2
        cat $tmpdir/stop.out >&2
        fail "unexpected NotRunning reply"
    fi

    cleanup
    trap - EXIT
INNER

if [[ "$status" -eq 0 ]]; then
    echo "smoke test passed"
else
    echo "smoke test failed" >&2
fi
exit "$status"
