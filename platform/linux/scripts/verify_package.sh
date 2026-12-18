#!/usr/bin/env bash
# Verify a packaged TrustTunnel Linux adapter artifact (ZIP or installed staging dir):
# unpack it, check the layout, then link and run the minimal consumer from tt_consumer/
# with the same transitive dependency set the artifact was built with.
#
# Usage: verify_package.sh <zip-or-staging-dir> [--build-dir <dir>] [--build-type <t>] [--no-link]

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: verify_package.sh <zip-or-staging-dir> [--build-dir <dir>] [--build-type <t>] [--no-link]

Unpacks the ZIP (or takes an installed staging directory), checks the artifact
layout, then links and runs the minimal consumer from tt_consumer/ with the
same transitive dependency set the artifact was built with.

Options:
  --build-dir <dir>   CMake build directory the artifact was installed from
                      (default platform/linux/build/<host arch>)
  --build-type <t>    build type used for the Conan generators lookup
  --no-link           skip the link/run step (layout and symbol check only)
EOF
    exit 1
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLATFORM_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CONSUMER_SRC="$SCRIPT_DIR/tt_consumer"

ARTIFACT=""
BUILD_DIR=""
BUILD_TYPE="RelWithDebInfo"
NO_LINK=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --build-dir)
            [[ $# -ge 2 ]] || usage
            BUILD_DIR="$2"
            shift 2
            ;;
        --build-type)
            [[ $# -ge 2 ]] || usage
            BUILD_TYPE="$2"
            shift 2
            ;;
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
    "$INSTALL_PREFIX/lib/libtrusttunnel.a" \
    "$INSTALL_PREFIX/lib/cmake/TrustTunnelClientLinux/TrustTunnelClientLinuxConfig.cmake" \
    "$INSTALL_PREFIX/LICENSE"
do
    if [[ ! -e "$expected" ]]; then
        echo "Artifact layout error: $expected is missing" >&2
        exit 1
    fi
done
echo "Layout: OK"

if ! nm "$INSTALL_PREFIX/lib/libtrusttunnel.a" 2>/dev/null | grep ' T trusttunnel_start_ex' >/dev/null; then
    echo "libtrusttunnel.a does not export trusttunnel_start_ex" >&2
    exit 1
fi
echo "Symbols: OK"

if [[ "$NO_LINK" -eq 1 ]]; then
    echo "Link check: skipped (--no-link)"
    exit 0
fi

BUILD_DIR="${BUILD_DIR:-$PLATFORM_DIR/build/$(uname -m)}"
GENERATORS_DIR="$BUILD_DIR/conan/build/$BUILD_TYPE/generators"
RUST_DIR="release"
if [[ "$BUILD_TYPE" == "Debug" ]]; then
    RUST_DIR="debug"
fi

for archive in \
    "$BUILD_DIR/trusttunnel/trusttunnel/libvpnlibs_trusttunnel.a" \
    "$BUILD_DIR/trusttunnel/core/libvpnlibs_core.a" \
    "$BUILD_DIR/net/libvpnlibs_net.a" \
    "$BUILD_DIR/tcpip/libvpnlibs_tcpip.a" \
    "$BUILD_DIR/common/libvpnlibs_common.a"
do
    if [[ ! -e "$archive" ]]; then
        echo "Transitive archive not found: $archive" >&2
        echo "Pass the build directory the artifact was installed from with --build-dir" >&2
        exit 1
    fi
done
if [[ ! -d "$GENERATORS_DIR" ]]; then
    echo "Conan CMakeDeps generators not found: $GENERATORS_DIR" >&2
    exit 1
fi

command -v clang >/dev/null && command -v clang++ >/dev/null || {
    echo "clang/clang++ are required: the artifact is built with Clang + libc++" >&2
    exit 1
}

CONSUMER_BUILD="$(mktemp -d /tmp/tt-consumer.XXXXXX)"

echo "Consumer project: $CONSUMER_SRC"
cmake -S "$CONSUMER_SRC" -B "$CONSUMER_BUILD/build" -G Ninja \
    -DCMAKE_BUILD_TYPE="$BUILD_TYPE" \
    -DCMAKE_C_COMPILER=clang \
    -DCMAKE_CXX_COMPILER=clang++ \
    -DCMAKE_CXX_FLAGS="-stdlib=libc++" \
    -DCMAKE_PREFIX_PATH="$INSTALL_PREFIX" \
    -DTT_DEPS_DIR="$BUILD_DIR" \
    -DTT_GENERATORS_DIR="$GENERATORS_DIR" \
    -DTT_RUST_BUILD_DIR="$RUST_DIR"
cmake --build "$CONSUMER_BUILD/build"

"$CONSUMER_BUILD/build/tt_consumer"
echo "Consumer run: OK"
