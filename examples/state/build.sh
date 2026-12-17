#!/bin/sh
# Preserve a symbol key for each stripped slice.
set -eu
out=${1:-$(mktemp -d)}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$(dirname "$0")"
for arch in arm64 arm64e; do
    target="$arch-apple-macosx15.0"
    xcrun clang -O1 -fvisibility=hidden -target "$target" -c Ledger.c -o "$out/$arch.c.o"
    xcrun swiftc -O -target "$target" -module-cache-path "$out/cache" \
        -module-name StateDemo -import-objc-header Ledger.h main.swift Quote.swift \
        "$out/$arch.c.o" -o "$out/$arch"
    xcrun strip -S -x -o "$out/$arch.stripped" "$out/$arch"
done
xcrun lipo -create "$out/arm64.stripped" "$out/arm64e.stripped" -output "$out/StateUniversal"
printf '%s\n' "$out/StateUniversal"
