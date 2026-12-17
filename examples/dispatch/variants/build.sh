#!/bin/sh
# Keep each stripped copy beside the executable that supplies its symbol key.
set -eu
out=${1:-$(mktemp -d)}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$(dirname "$0")"
for arch in arm64 arm64e; do
    target="$arch-apple-macosx15.0"
    xcrun clang++ -O -target "$target" -fvisibility=hidden -c Multiple.cpp -o "$out/$arch.o"
    xcrun swiftc -O -target "$target" -module-cache-path "$out/cache" \
        -module-name DispatchVariants -import-objc-header Multiple.h main.swift Cases.swift \
        "$out/$arch.o" -lc++ -o "$out/$arch"
    xcrun strip -S -x -o "$out/$arch.stripped" "$out/$arch"
done
printf '%s\n' "$out"
