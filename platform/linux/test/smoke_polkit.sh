#!/usr/bin/env bash
# Smoke test for the daemon's Polkit authorization path on a private bus.
#
# A fake polkitd (test/fake_polkit) owns org.freedesktop.PolicyKit1. The daemon runs with
# --system, but DBUS_SYSTEM_BUS_ADDRESS points at the private session bus, so the root bypass
# does not apply and every Start/Stop goes through CheckAuthorization.
#
# Scenarios: allow, deny, authority error, a second request rejected while the first waits for a
# verdict, and the reply to the parked request at shutdown.
#
# Usage: ./smoke_polkit.sh /path/to/trusttunneld /path/to/fake_polkit

set -euo pipefail

BIN="${1:-}"
FAKE="${2:-}"
if [[ -z "$BIN" || -z "$FAKE" ]]; then
    echo "Usage: $0 /path/to/trusttunneld /path/to/fake_polkit" >&2
    exit 2
fi
for tool in busctl dbus-run-session; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Error: $tool is required" >&2
        exit 1
    fi
done

# The daemon bypasses Polkit for root callers, so the scenario would not exercise the authority
if [[ "$(id -u)" -eq 0 ]]; then
    echo "SKIP: the daemon bypasses Polkit for root callers" >&2
    exit 0
fi

VALID_CONFIG='vpn_mode = "general"

[endpoint]
hostname = "localhost"
addresses = ["127.0.0.1:1"]
username = "user"
password = "pass"
upstream_protocol = "http2"

[listener.socks]
address = "127.0.0.1:0"'

export TRUSTTUNNELD_BIN="$BIN"
export FAKE_POLKIT_BIN="$FAKE"
export VALID_CONFIG

# Runs one authorization scenario. The argument is the fake polkitd mode: --allow, --deny or
# --error.
run_case() {
    dbus-run-session -- bash -s -- "$1" <<'INNER'
        set -u
        mode="$1"
        # Make the daemon's system-bus connection point at the private bus
        export DBUS_SYSTEM_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS"
        bus="busctl --user call com.adguard.TrustTunnel /com/adguard/TrustTunnel com.adguard.TrustTunnel.Vpn1"

        tmpdir="$(mktemp -d)"
        cleanup() {
            kill "${pid:-}" "${fake:-}" 2>/dev/null || true
            wait "${pid:-}" "${fake:-}" 2>/dev/null || true
            rm -rf "$tmpdir"
        }
        trap cleanup EXIT

        "$FAKE_POLKIT_BIN" "$mode" > "$tmpdir/fake.log" 2>&1 &
        fake=$!

        # The fake authority prints its banner only after it owns the bus name
        fake_ready=0
        for _ in $(seq 1 60); do
            if grep -q '^fake polkitd:' "$tmpdir/fake.log" 2>/dev/null; then
                fake_ready=1
                break
            fi
            sleep 0.1
        done
        if [[ "$fake_ready" -ne 1 ]]; then
            echo "the fake authority did not become ready" >&2
            cat "$tmpdir/fake.log" 2>/dev/null >&2
            exit 1
        fi

        "$TRUSTTUNNELD_BIN" --system > "$tmpdir/daemon.log" 2>&1 &
        pid=$!

        ready=0
        for _ in $(seq 1 50); do
            if $bus GetState >/dev/null 2>&1; then
                ready=1
                break
            fi
            sleep 0.1
        done
        if [[ "$ready" != 1 ]]; then
            echo "trusttunneld did not become ready" >&2
            cat "$tmpdir/daemon.log" >&2
            exit 1
        fi

        if [[ "$mode" == "--allow" ]]; then
            if ! $bus Start s "$VALID_CONFIG"; then
                echo "Start was not authorized" >&2
                exit 1
            fi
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
                echo "GetState did not return to DISCONNECTED after a failed connect" >&2
                exit 1
            fi
            if ! $bus Stop; then
                echo "Stop was not authorized" >&2
                exit 1
            fi
        else
            if $bus Start s "$VALID_CONFIG" > "$tmpdir/start.out" 2>&1; then
                echo "Start unexpectedly succeeded" >&2
                exit 1
            fi
            if [[ "$mode" == "--deny" ]]; then
                grep -q 'Not authorized to control the VPN' "$tmpdir/start.out" ||
                    { echo "Start did not report AccessDenied:" >&2; cat "$tmpdir/start.out" >&2; exit 1; }
            else
                grep -q 'Simulated failure' "$tmpdir/start.out" ||
                    { echo "Start did not report the Polkit error:" >&2; cat "$tmpdir/start.out" >&2; exit 1; }
            fi
        fi

        # The fake authority must have received the request
        if ! grep -q 'CheckAuthorization request received' "$tmpdir/fake.log"; then
            echo "the Polkit request never reached the authority" >&2
            cat "$tmpdir/fake.log" >&2
            exit 1
        fi

        cleanup
        trap - EXIT
INNER
}

# A second Start/Stop while the first is waiting for a Polkit verdict is rejected as busy.
run_busy_case() {
    dbus-run-session -- bash <<'INNER'
        set -u
        export DBUS_SYSTEM_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS"
        bus="busctl --user call com.adguard.TrustTunnel /com/adguard/TrustTunnel com.adguard.TrustTunnel.Vpn1"

        tmpdir="$(mktemp -d)"
        cleanup() {
            kill "${pid:-}" "${fake:-}" "${start_pid:-}" 2>/dev/null || true
            wait "${pid:-}" "${fake:-}" "${start_pid:-}" 2>/dev/null || true
            rm -rf "$tmpdir"
        }
        trap cleanup EXIT

        "$FAKE_POLKIT_BIN" --delay 3 > "$tmpdir/fake.log" 2>&1 &
        fake=$!

        # The fake authority prints its banner only after it owns the bus name
        fake_ready=0
        for _ in $(seq 1 60); do
            if grep -q '^fake polkitd:' "$tmpdir/fake.log" 2>/dev/null; then
                fake_ready=1
                break
            fi
            sleep 0.1
        done
        if [[ "$fake_ready" -ne 1 ]]; then
            echo "the fake authority did not become ready" >&2
            cat "$tmpdir/fake.log" 2>/dev/null >&2
            exit 1
        fi

        "$TRUSTTUNNELD_BIN" --system > "$tmpdir/daemon.log" 2>&1 &
        pid=$!

        ready=0
        for _ in $(seq 1 50); do
            if $bus GetState >/dev/null 2>&1; then
                ready=1
                break
            fi
            sleep 0.1
        done
        if [[ "$ready" != 1 ]]; then
            echo "trusttunneld did not become ready" >&2
            cat "$tmpdir/daemon.log" >&2
            exit 1
        fi

        # The first Start is parked waiting for the delayed Polkit verdict; the second must be
        # rejected immediately instead of queueing behind it.
        $bus Start s "$VALID_CONFIG" > "$tmpdir/start.out" 2>&1 &
        start_pid=$!
        # Wait until the first request is on the authority's side, so the busy rejection below is
        # not a race with the submission itself
        sent=0
        for _ in $(seq 1 50); do
            if grep -q 'CheckAuthorization request received' "$tmpdir/fake.log"; then
                sent=1
                break
            fi
            sleep 0.1
        done
        if [[ "$sent" != 1 ]]; then
            echo "the first Start never reached the authority" >&2
            cat "$tmpdir/fake.log" >&2
            exit 1
        fi
        if $bus Start s "$VALID_CONFIG" > "$tmpdir/busy.out" 2>&1; then
            echo "the second Start unexpectedly succeeded while the first was pending" >&2
            exit 1
        fi
        grep -q 'Another Start/Stop request is already in progress' "$tmpdir/busy.out" ||
            { echo "the second Start was not answered as busy:" >&2; cat "$tmpdir/busy.out" >&2; exit 1; }

        wait "$start_pid" ||
            { echo "Start was not authorized:" >&2; cat "$tmpdir/start.out" >&2; exit 1; }
        grep -q 'CheckAuthorization request received' "$tmpdir/fake.log" ||
            { echo "the Polkit request never reached the authority" >&2; cat "$tmpdir/fake.log" >&2; exit 1; }

        cleanup
        trap - EXIT
INNER
}

# A request parked on a Polkit verdict must be answered when the daemon shuts down: the teardown
# sends the reply after sd_event_loop(), which only reaches the caller because the bus is kept
# open past the loop exit (sd_bus_set_close_on_exit(bus, false)).
run_shutdown_case() {
    dbus-run-session -- bash <<'INNER'
        set -u
        export DBUS_SYSTEM_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS"
        bus="busctl --user call com.adguard.TrustTunnel /com/adguard/TrustTunnel com.adguard.TrustTunnel.Vpn1"

        tmpdir="$(mktemp -d)"
        cleanup() {
            kill "${pid:-}" "${fake:-}" "${start_pid:-}" 2>/dev/null || true
            wait "${pid:-}" "${fake:-}" "${start_pid:-}" 2>/dev/null || true
            rm -rf "$tmpdir"
        }
        trap cleanup EXIT

        # The verdict must not arrive before the shutdown does
        "$FAKE_POLKIT_BIN" --delay 30 > "$tmpdir/fake.log" 2>&1 &
        fake=$!

        # The fake authority prints its banner only after it owns the bus name
        fake_ready=0
        for _ in $(seq 1 60); do
            if grep -q '^fake polkitd:' "$tmpdir/fake.log" 2>/dev/null; then
                fake_ready=1
                break
            fi
            sleep 0.1
        done
        if [[ "$fake_ready" -ne 1 ]]; then
            echo "the fake authority did not become ready" >&2
            cat "$tmpdir/fake.log" 2>/dev/null >&2
            exit 1
        fi

        "$TRUSTTUNNELD_BIN" --system > "$tmpdir/daemon.log" 2>&1 &
        pid=$!

        ready=0
        for _ in $(seq 1 50); do
            if $bus GetState >/dev/null 2>&1; then
                ready=1
                break
            fi
            sleep 0.1
        done
        if [[ "$ready" != 1 ]]; then
            echo "trusttunneld did not become ready" >&2
            cat "$tmpdir/daemon.log" >&2
            exit 1
        fi

        # Park Start on the delayed verdict; the timeout only bounds the regression path
        timeout 30 $bus Start s "$VALID_CONFIG" > "$tmpdir/start.out" 2>&1 &
        start_pid=$!
        # Wait until the request is on the authority's side before shutting down; a fixed sleep would
        # race with the submission itself
        sent=0
        for _ in $(seq 1 50); do
            if grep -q 'CheckAuthorization request received' "$tmpdir/fake.log"; then
                sent=1
                break
            fi
            sleep 0.1
        done
        if [[ "$sent" != 1 ]]; then
            echo "the Polkit request never reached the authority" >&2
            cat "$tmpdir/fake.log" >&2
            exit 1
        fi

        kill -TERM "$pid"
        exited=0
        for _ in $(seq 1 150); do
            if ! kill -0 "$pid" 2>/dev/null; then
                exited=1
                break
            fi
            sleep 0.2
        done
        if [[ "$exited" != 1 ]]; then
            echo "the daemon did not exit after SIGTERM" >&2
            cat "$tmpdir/daemon.log" >&2
            exit 1
        fi
        wait "$pid" 2>/dev/null || true

        # The call must fail with the shutdown error, not be dropped with a Disconnected reply
        if wait "$start_pid"; then
            echo "the parked Start unexpectedly succeeded" >&2
            exit 1
        fi
        grep -q 'The daemon is shutting down' "$tmpdir/start.out" || {
            echo "the parked Start was not answered with the shutdown error:" >&2
            cat "$tmpdir/start.out" >&2
            exit 1
        }
        grep -q 'Daemon exited gracefully' "$tmpdir/daemon.log" ||
            { echo "the daemon did not log a graceful exit:" >&2; cat "$tmpdir/daemon.log" >&2; exit 1; }

        cleanup
        trap - EXIT
INNER
}

status=0
run_case --allow || status=$?
run_case --deny || status=$?
run_case --error || status=$?
run_busy_case || status=$?
run_shutdown_case || status=$?

if [[ "$status" -eq 0 ]]; then
    echo "polkit smoke test passed"
else
    echo "polkit smoke test failed" >&2
fi
exit "$status"
