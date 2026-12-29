#!/usr/bin/env bash
# Build the TrustTunnel Linux adapter and package it into a ZIP artifact
# (platform/linux/artifacts/trusttunnel-client-linux-<version>-<arch>.zip), using
# Clang + libc++ and the Conan dependencies from cmake/conan_bootstrap.cmake.
#
# Usage: build_and_package.sh [--version <v>] [--arch <a>] [--build-type <t>] [--build-dir <dir>] [--no-strip]

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: build_and_package.sh [--version <v>] [--arch <a>] [--build-type <t>] [--build-dir <dir>] [--no-strip]

Configures and builds the Linux adapter and installs it into a staging directory,
then packs it as trusttunnel-client-linux-<version>-<arch>.zip under
platform/linux/artifacts/. The version defaults to $TT_CLIENT_VERSION, then
`git describe --tags --match 'v*'` without the leading v, then 0.0.0-local.

Options:
  --version <v>       package version override
  --arch <a>          architecture name in the file name (default: uname -m)
  --build-type <t>    CMake build type (default: RelWithDebInfo)
  --build-dir <dir>   CMake build directory (default: platform/linux/build/<arch>)
  --no-strip          keep debug information in libtrusttunnel.so

Environment:
  TT_CMAKE_ARGS       extra CMake configure arguments
EOF
    exit 1
}

ARCH=""
BUILD_TYPE="RelWithDebInfo"
VERSION=""
BUILD_DIR=""
STRIP=1

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            [[ $# -ge 2 ]] || usage
            VERSION="$2"
            shift 2
            ;;
        --arch)
            [[ $# -ge 2 ]] || usage
            ARCH="$2"
            shift 2
            ;;
        --build-type)
            [[ $# -ge 2 ]] || usage
            BUILD_TYPE="$2"
            shift 2
            ;;
        --build-dir)
            [[ $# -ge 2 ]] || usage
            BUILD_DIR="$2"
            shift 2
            ;;
        --no-strip)
            STRIP=0
            shift
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo "Unknown argument: $1" >&2
            usage
            ;;
    esac
done

command -v clang >/dev/null && command -v clang++ >/dev/null || {
    echo "clang/clang++ are required: the adapter is built with Clang + libc++" >&2
    exit 1
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLATFORM_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
ROOT_DIR="$(cd "$PLATFORM_DIR/../.." && pwd)"

if [[ -z "$ARCH" ]]; then
    ARCH="$(uname -m)"
fi

if [[ -z "$VERSION" ]]; then
    if [[ -n "${TT_CLIENT_VERSION:-}" ]]; then
        VERSION="$TT_CLIENT_VERSION"
    else
        VERSION="$(git -C "$ROOT_DIR" describe --tags --match 'v*' 2>/dev/null | sed -e 's/^v//')" || VERSION=""
    fi
fi
if [[ -z "$VERSION" ]]; then
    VERSION="0.0.0-local"
fi

BUILD_DIR="${BUILD_DIR:-$PLATFORM_DIR/build/$ARCH}"
STAGING_NAME="trusttunnel-client-linux-$VERSION-$ARCH"
STAGING_DIR="$PLATFORM_DIR/staging/$STAGING_NAME"
ARTIFACTS_DIR="$PLATFORM_DIR/artifacts"
ARTIFACT_PATH="$ARTIFACTS_DIR/$STAGING_NAME.zip"

echo "=== TrustTunnel Linux adapter packaging ==="
echo "Version:   $VERSION"
echo "Arch:      $ARCH"
echo "BuildType: $BUILD_TYPE"
echo "BuildDir:  $BUILD_DIR"

# A fresh staging directory: `cmake --install` does not remove stale files.
rm -rf "$STAGING_DIR"
mkdir -p "$ARTIFACTS_DIR"

# CMake is configured directly rather than through the root CMakePresets.json: this script builds
# from platform/linux/ as the source root and needs a per-run staging prefix and a fixed libdir,
# which the root presets cannot express. The compiler and build type match the
# clang-relwithdebinfo preset.
# shellcheck disable=SC2086
cmake -S "$PLATFORM_DIR" -B "$BUILD_DIR" -G Ninja \
    -DCMAKE_BUILD_TYPE="$BUILD_TYPE" \
    -DCMAKE_C_COMPILER=clang \
    -DCMAKE_CXX_COMPILER=clang++ \
    -DCMAKE_CXX_FLAGS="-stdlib=libc++" \
    -DCMAKE_INSTALL_PREFIX="$STAGING_DIR" \
    -DCMAKE_INSTALL_LIBDIR=lib \
    -DTT_CLIENT_VERSION="$VERSION" \
    ${TT_CMAKE_ARGS:-}

cmake --build "$BUILD_DIR" --target trusttunnel_linux
cmake --install "$BUILD_DIR"

if [[ "$STRIP" -eq 1 ]]; then
    STRIP_TOOL="$(command -v llvm-strip || command -v strip)"
    if [[ -z "$STRIP_TOOL" ]]; then
        echo "Neither llvm-strip nor strip found: pass --no-strip or install binutils/llvm" >&2
        exit 1
    fi
    echo "Stripping unneeded symbols from libtrusttunnel.so with $STRIP_TOOL"
    # The dynamic symbol table (the exported C API) is kept; debug and local symbols go away.
    "$STRIP_TOOL" --strip-unneeded "$STAGING_DIR/lib/libtrusttunnel.so"
fi

rm -f "$ARTIFACT_PATH"
(cd "$PLATFORM_DIR/staging" && cmake -E tar cf "$ARTIFACT_PATH" --format=zip -- "$STAGING_NAME")

echo ""
echo "=== Package created ==="
echo "Archive: $ARTIFACT_PATH"
echo ""
echo "--- Archive contents ---"
cmake -E tar tf "$ARTIFACT_PATH"
