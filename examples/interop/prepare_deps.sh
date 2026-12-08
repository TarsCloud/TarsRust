#!/usr/bin/env bash
set -euo pipefail

# Clones upstream TarsGo and TarsCpp source (into gitignored target/interop-deps/)
# and builds the minimal TarsCpp C++ libraries needed for local 3-language interop tests.
#
# Override paths via environment variables:
#   DEPS_DIR            (default: <repo_root>/target/interop-deps)
#   TARSGO_DIR          (default: $DEPS_DIR/TarsGo)
#   TARSCPP_DIR         (default: $DEPS_DIR/TarsCpp)
#   TARSCPP_INSTALL_DIR (default: $DEPS_DIR/tarscpp-install)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

DEPS_DIR="${DEPS_DIR:-$REPO_ROOT/target/interop-deps}"
TARSGO_DIR="${TARSGO_DIR:-$DEPS_DIR/TarsGo}"
TARSCPP_DIR="${TARSCPP_DIR:-$DEPS_DIR/TarsCpp}"
TARSCPP_INSTALL_DIR="${TARSCPP_INSTALL_DIR:-$DEPS_DIR/tarscpp-install}"

mkdir -p "$DEPS_DIR"

if [ ! -d "$TARSGO_DIR" ]; then
  echo "[prepare_deps] Cloning TarsGo into $TARSGO_DIR ..."
  git clone --depth 1 https://github.com/TarsCloud/TarsGo.git "$TARSGO_DIR"
else
  echo "[prepare_deps] Using existing TarsGo at $TARSGO_DIR"
fi

if [ ! -d "$TARSCPP_DIR" ]; then
  echo "[prepare_deps] Cloning TarsCpp into $TARSCPP_DIR ..."
  git clone --depth 1 https://github.com/TarsCloud/TarsCpp.git "$TARSCPP_DIR"
  git -C "$TARSCPP_DIR" submodule update --init --depth 1 servant/protocol
else
  echo "[prepare_deps] Using existing TarsCpp at $TARSCPP_DIR"
fi

if [ ! -f "$TARSCPP_INSTALL_DIR/lib/libtarsservant.a" ] || [ ! -f "$TARSCPP_INSTALL_DIR/lib/libtarsutil.a" ]; then
  echo "[prepare_deps] Building minimal TarsCpp libraries into $TARSCPP_INSTALL_DIR ..."
  # Needed on CMake 4.x because ExternalProject ADD_gtest uses cmake_minimum_required < 3.5
  export CMAKE_POLICY_VERSION_MINIMUM=3.5
  cmake -S "$TARSCPP_DIR" -B "$TARSCPP_DIR/build" \
    -DCMAKE_INSTALL_PREFIX="$TARSCPP_INSTALL_DIR" \
    -DONLY_LIB=ON \
    -DTARS_MYSQL=OFF \
    -DTARS_GZIP=OFF \
    -DTARS_SSL=OFF \
    -DTARS_HTTP2=OFF \
    -DTARS_PROTOBUF=OFF

  JOBS="$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)"
  cmake --build "$TARSCPP_DIR/build" --target tarsutil tars2cpp tarsservant TUP-TARS -j"$JOBS"

  # Stage headers and static libraries directly (avoids upstream install writing to $HOME/tarsproto)
  rm -rf "$TARSCPP_INSTALL_DIR"
  mkdir -p "$TARSCPP_INSTALL_DIR"/{include,lib,bin}
  cp -R "$TARSCPP_DIR/util/include/util" \
        "$TARSCPP_DIR/servant/servant" \
        "$TARSCPP_DIR/servant/promise" \
        "$TARSCPP_DIR/servant/tup" \
        "$TARSCPP_DIR/servant/jmem" \
        "$TARSCPP_INSTALL_DIR/include/"
  cp "$TARSCPP_DIR/build/lib/"libtars{util,servant,sparse}.a "$TARSCPP_INSTALL_DIR/lib/"
  cp "$TARSCPP_DIR/build/bin/tars2cpp" "$TARSCPP_INSTALL_DIR/bin/"
else
  echo "[prepare_deps] Using existing TarsCpp install at $TARSCPP_INSTALL_DIR"
fi

echo "[prepare_deps] Ready:"
echo "  TARSGO_DIR=$TARSGO_DIR"
echo "  TARSCPP_INSTALL_DIR=$TARSCPP_INSTALL_DIR"
