#!/usr/bin/env bash
# Verify a packaged TrustTunnel Linux adapter artifact (ZIP or installed staging dir):
# unpack it, check the layout, the exported symbols and the dynamic dependencies, then link and
# run the minimal consumer from tt_consumer/ against the installed package.
#
# Usage: verify_package.sh <zip-or-staging-dir> [--no-link]

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: verify_package.sh <zip-or-staging-dir> [--no-link]

Unpacks the ZIP (or takes an installed staging directory), checks the artifact
layout, the exported symbols and the dynamic dependencies, then links and runs
the minimal consumer from tt_consumer/ against the installed package.

Options:
  --no-link           skip the link/run step (layout and symbol check only)
EOF
    exit 1
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONSUMER_SRC="$SCRIPT_DIR/tt_consumer"

ARTIFACT=""
NO_LINK=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-link)
            NO_LINK=1
            shift
            ;;
        -h|--help)
            usage
            ;;
        *)
            if [[ -n "$ARTIFACT" ]]; then
                echo "Unexpected argument: $1" >&2
                usage
            fi
            ARTIFACT="$1"
            shift
            ;;
    esac
done

[[ -n "$ARTIFACT" ]] || usage

TMP_DIR=""
CONSUMER_BUILD=""
cleanup() {
    [[ -z "$TMP_DIR" ]] || rm -rf "$TMP_DIR"
    [[ -z "$CONSUMER_BUILD" ]] || rm -rf "$CONSUMER_BUILD"
}
trap cleanup EXIT

if [[ -d "$ARTIFACT" ]]; then
    INSTALL_PREFIX="$ARTIFACT"
elif [[ -f "$ARTIFACT" ]]; then
    # The extraction below changes the working directory, so keep everything absolute.
    ARTIFACT="$(cd "$(dirname "$ARTIFACT")" && printf '%s/%s\n' "$PWD" "$(basename "$ARTIFACT")")"
    TMP_DIR="$(mktemp -d /tmp/tt-verify.XXXXXX)"
    (cd "$TMP_DIR" && cmake -E tar xf "$ARTIFACT")
    INSTALL_PREFIX="$(find "$TMP_DIR" -mindepth 1 -maxdepth 1 -type d | head -1)"
else
    echo "Not a file or directory: $ARTIFACT" >&2
    usage
fi

echo "=== TrustTunnel Linux adapter package verification ==="
echo "Install prefix: $INSTALL_PREFIX"

for expected in \
    "$INSTALL_PREFIX/include/trusttunnel/trusttunnel.h" \
    "$INSTALL_PREFIX/lib/libtrusttunnel.so" \
    "$INSTALL_PREFIX/lib/cmake/TrustTunnelClientLinux/TrustTunnelClientLinuxConfig.cmake" \
    "$INSTALL_PREFIX/LICENSE"
do
    if [[ ! -e "$expected" ]]; then
        echo "Artifact layout error: $expected is missing" >&2
        exit 1
    fi
done
echo "Layout: OK"

LIB="$INSTALL_PREFIX/lib/libtrusttunnel.so"

# Only the four C API functions may be exported; everything else (libc++, the Conan dependencies,
# the Rust FFI) must stay hidden inside the shared library.
mapfile -t actual_symbols < <(nm -D --defined-only "$LIB" | awk 'NF >= 3 && $2 != "U" {print $3}' | LC_ALL=C sort)
mapfile -t expected_symbols < <(printf '%s\n' \
    trusttunnel_start \
    trusttunnel_start_ex \
    trusttunnel_stop \
    trusttunnel_stop_ex | LC_ALL=C sort)
if [[ "${actual_symbols[*]}" != "${expected_symbols[*]}" ]]; then
    echo "Unexpected exported symbols in libtrusttunnel.so:" >&2
    printf '  %s\n' "${actual_symbols[@]}" >&2
    echo "Expected exactly: ${expected_symbols[*]}" >&2
    exit 1
fi
echo "Exported symbols: OK (${expected_symbols[*]})"

# The package is self-contained: no libc++ runtime and no Conan dependency may appear in NEEDED.
allowed_needed=(
    "libc.so.6"
    "libm.so.6"
    "libgcc_s.so.1"
    "libpthread.so.0"
    "libdl.so.2"
    "libresolv.so.2"
    "ld-linux*.so.*"
)
mapfile -t needed_libs < <(readelf -d "$LIB" | sed -n 's/.*(NEEDED).*\[\(.*\)\].*/\1/p')
unexpected=()
for lib in "${needed_libs[@]}"; do
    allowed=0
    for candidate in "${allowed_needed[@]}"; do
        # Unquoted $candidate enables glob patterns such as "ld-linux*.so.*".
        if [[ "$lib" == $candidate ]]; then
            allowed=1
            break
        fi
    done
    if [[ "$allowed" -eq 0 ]]; then
        unexpected+=("$lib")
    fi
done
if [[ ${#unexpected[@]} -gt 0 ]]; then
    echo "Unexpected NEEDED entries in libtrusttunnel.so: ${unexpected[*]}" >&2
    echo "The library must be self-contained: no libc++/libc++abi runtime and no Conan libraries." >&2
    exit 1
fi
echo "Dynamic dependencies: OK (${needed_libs[*]:-none})"

if [[ "$NO_LINK" -eq 1 ]]; then
    echo "Link check: skipped (--no-link)"
    exit 0
fi

CONSUMER_BUILD="$(mktemp -d /tmp/tt-consumer.XXXXXX)"

echo "Consumer project: $CONSUMER_SRC"
cmake -S "$CONSUMER_SRC" -B "$CONSUMER_BUILD/build" -G Ninja \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DCMAKE_PREFIX_PATH="$INSTALL_PREFIX"
cmake --build "$CONSUMER_BUILD/build"

if ldd "$CONSUMER_BUILD/build/tt_consumer" | grep -q 'not found'; then
    echo "ldd reports unresolved dependencies for tt_consumer:" >&2
    ldd "$CONSUMER_BUILD/build/tt_consumer" >&2
    exit 1
fi

LD_LIBRARY_PATH="$INSTALL_PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    "$CONSUMER_BUILD/build/tt_consumer"
echo "Consumer run: OK"
