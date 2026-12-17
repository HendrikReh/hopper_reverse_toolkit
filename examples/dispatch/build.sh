#!/bin/sh
# Build outside the source tree. Keep the unstripped slices as a symbol key.
set -eu
out=${1:-$(mktemp -d)}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$(dirname "$0")"
for arch in arm64 arm64e; do
    target="$arch-apple-macosx15.0"
    xcrun clang -O1 -fvisibility=hidden -target "$target" -c Callback.c -o "$out/$arch.c.o"
    xcrun clang++ -O1 -fvisibility=hidden -target "$target" -c Virtual.cpp -o "$out/$arch.cpp.o"
    xcrun swiftc -O -target "$target" -module-cache-path "$out/cache" \
        -module-name DispatchDemo -import-objc-header Calls.h main.swift Render.swift \
        "$out/$arch.c.o" "$out/$arch.cpp.o" -lc++ -o "$out/$arch"
    xcrun strip -S -x -o "$out/$arch.stripped" "$out/$arch"
done
xcrun lipo -create "$out/arm64.stripped" "$out/arm64e.stripped" -output "$out/DispatchUniversal"
printf '%s\n' "$out/DispatchUniversal"
