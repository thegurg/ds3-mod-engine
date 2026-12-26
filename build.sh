#!/usr/bin/env bash
# Cross-compiles ds3drop.exe for Windows using zig's bundled mingw-w64 toolchain.
set -euo pipefail
cd "$(dirname "$0")"

mkdir -p dist
zig cc -target x86_64-windows-gnu -std=c11 -O2 -Wall -Wextra \
    -o dist/ds3drop.exe \
    src/main.c src/ds3.c src/items.c

echo "built dist/ds3drop.exe"

zig cc -target x86_64-windows-gnu -std=c11 -O2 -Wall -Wextra \
    -o dist/ds3cheats.exe \
    src/cheats/main.c src/ds3.c src/items.c

echo "built dist/ds3cheats.exe"
