# PreviewUniversal

[Start the Hopper walkthrough](../docs/preview-universal.md) with the checked-in [PreviewUniversal](PreviewUniversal). This 133,728-byte Mach-O executable contains optimized, stripped arm64 and arm64e builds of [Preview.swift](../tests/fixtures/Preview.swift). The program chooses one of two renderers, prints its name and prints the computed page value. Static analysis requires no execution.

To compare several callers and inspect Swift protocol metadata, continue with the [DispatchUniversal walkthrough](../docs/dispatch-universal.md) and its [source and address card](dispatch/README.md).

To follow stored fields and compare results that share a condition, open [StateUniversal](StateUniversal). See the [illustrated walkthrough](../docs/state-universal.md) and [source, build and address card](state/README.md).

## Verify the example

From the repository root on macOS, check the file before using the walkthrough's addresses.

```sh
shasum -a 256 examples/PreviewUniversal
xcrun lipo -info examples/PreviewUniversal
xcrun dwarfdump --uuid examples/PreviewUniversal
```

| Identity | Value |
|---|---|
| SHA-256 of the entire file | `7d23ea7a82ee0221d407cddad3efb137d69d3dc9f962eb8127a92ddf085ca0d4` |
| arm64 UUID | `C5AE8510-2744-3C18-8DBA-47589E94DF71` |
| arm64e UUID | `A5E34C52-8526-3395-B614-EBA7F6ED9C58` |

Explain This Call hashes only the selected slice. Its `image.sha256` will differ from the whole-file digest above.

## Rebuild from source

The example uses Apple Swift 6.4.2, module `Preview` and a macOS 15.0 deployment target. Run these commands from the repository root with recent Apple Command Line Tools. The output goes into a separate temporary directory, alongside the unstripped executables and their stripped copies.

```sh
build=$(mktemp -d)
for arch in arm64 arm64e; do
  xcrun swiftc -O -g -target "$arch-apple-macosx15.0" -module-name Preview \
    tests/fixtures/Preview.swift -o "$build/$arch"
  xcrun strip -S -x -o "$build/$arch.stripped" "$build/$arch"
done
xcrun lipo -create "$build/arm64.stripped" "$build/arm64e.stripped" \
  -output "$build/PreviewUniversal"
printf '%s\n' "$build/PreviewUniversal"
```

Toolchain changes can alter the UUID, bytes and addresses. Keep the checked-in file for the [address card](../docs/preview-universal.md#address-card). To locate the call in a new build, follow the [symbol and disassembly steps](../docs/hopper_explain_call.md#reproduce-the-swift-case) or run `python3 -m unittest -v tests.test_compiled_swift`. That test builds its own copies and locates the call independently.
