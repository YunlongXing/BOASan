#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if command -v cmake >/dev/null 2>&1; then
  cmake -S "$ROOT_DIR/runtime" -B "$ROOT_DIR/build/runtime" -DCMAKE_BUILD_TYPE=RelWithDebInfo
  cmake --build "$ROOT_DIR/build/runtime"
else
  BUILD_DIR="$ROOT_DIR/build/runtime"
  CC_BIN="${CC:-cc}"
  mkdir -p "$BUILD_DIR"
  "$CC_BIN" -O2 -g -fPIC -pthread -I "$ROOT_DIR/runtime" -shared \
    -o "$BUILD_DIR/libboasan_rt.so" "$ROOT_DIR/runtime/boasan_rt.c" -ldl
  "$CC_BIN" -O2 -g -fPIC -pthread -I "$ROOT_DIR/runtime" -c \
    -o "$BUILD_DIR/boasan_rt.o" "$ROOT_DIR/runtime/boasan_rt.c"
  ar rcs "$BUILD_DIR/libboasan_rt.a" "$BUILD_DIR/boasan_rt.o"
fi
