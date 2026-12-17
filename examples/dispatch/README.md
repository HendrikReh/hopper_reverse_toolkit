# DispatchUniversal

Open [DispatchUniversal](../DispatchUniversal) in Hopper to compare direct, indirect and authenticated calls. The sample contains optimized, stripped arm64 and arm64e slices. You can complete all checks without running the executable.

[main.swift](main.swift) chooses a renderer, printer and canvas using the `--poster` flag. The default uses `Thumbnail`, `SmallPrinter` and `Renderer`. With the flag it chooses `Poster`, `LargePrinter` and `BorderRenderer`. Inspect [Render.swift](Render.swift), [Callback.c](Callback.c) and [Virtual.cpp](Virtual.cpp) to check your conclusions.

## Address card

These virtual addresses use the original base of `0x100000000`. The last column gives the source-level behavior. A stripped call site alone can leave several targets possible.

| Call | arm64 | arm64e | Expected behavior |
|---|---|---|---|
| Swift protocol | `0x100001408` | `0x100001504` | `viaProtocol` calls the `Rendering.render` witness for the selected value. |
| Swift class | `0x100001460` | `0x100001590` | `viaClass` calls `draw` through the class metadata. The subclass overrides it. |
| Objective-C | `0x100001480` | `0x1000015b4` | Both printers respond to `renderPage:`. The receiver depends on the flag. |
| Swift closure | `0x1000014a8` | `0x1000015e4` | `viaClosure` invokes a closure that adds the captured page number. |
| Direct Swift call | `0x1000014dc` | `0x10000161c` | `viaDirect` calls `scalePage` with competing inputs of 3 and 7. |
| First caller | `0x1000014f8` | `0x10000163c` | `firstPage` passes 3 to `viaDirect`. |
| Second caller | `0x100001514` | `0x10000165c` | `lastPage` passes 7 to `viaDirect`. |
| Loop | `0x100001540` | `0x10000168c` | `repeated` also calls `scalePage`. The loop leaves the argument unknown. |
| C function pointer | `0x1000016e8` | `0x100001848` | `via_callback` calls `double_page` through a function pointer. |
| C++ virtual method | `0x100001734` | `0x1000018b4` | `via_virtual` invokes `Paper::draw` through a `Canvas` reference. |

From the repository root, compare the two possible inputs with a single selected caller.

```sh
python3 hopper_explain_call.py examples/DispatchUniversal 0x10000161c --arch arm64e
python3 hopper_explain_call.py examples/DispatchUniversal 0x10000161c --arch arm64e --caller 0x10000165c
```

The Swift metadata in each slice identifies seven nominal types and one native protocol, `DispatchDemo.Rendering`. It includes the stored fields `Thumbnail.scale`, `Poster.margin`, `Renderer.offset` and the enum cases `Page.number` and `Page.cover`. The conformance descriptors point to witness table candidates at `0x100004038` for `Thumbnail` and `0x100004048` for `Poster`. A candidate comes from the signed relative offset at descriptor byte 8. [Explain This Call](../../docs/dispatch-universal.md#inspect-native-swift-dispatch) checks which table and type metadata reach the selected instruction. It reads a supported method slot only after validating the conformance and requirement. The runtime receiver remains unknown.

The [additional source fixtures](variants/README.md) cover unrelated conformers, generic and inherited protocols, associated types, escaping closures and C++ multiple inheritance.

## Verify and rebuild

The checked-in file uses Apple Swift 6.4.2, module `DispatchDemo` and a macOS 15 deployment target. Run these checks on macOS with Apple Command Line Tools.

```sh
shasum -a 256 examples/DispatchUniversal
xcrun lipo -info examples/DispatchUniversal
xcrun dwarfdump --uuid examples/DispatchUniversal
```

| Identity | Value |
|---|---|
| Whole-file SHA-256 | `31e729d6c5c8bba1891e98d4f9c32e87c3b2b3a4d78a5303ca7cf8d61491f658` |
| arm64 UUID | `1AC3659F-2FED-3238-BD8C-46FC1B20C9DE` |
| arm64e UUID | `063DF47D-B129-3616-85A0-9FF6DCDACE59` |

[build.sh](build.sh) compiles Swift and the two native helpers separately. It keeps an unstripped executable for each architecture, strips copies with `strip -S -x` and combines the stripped slices with `lipo`. Use a fresh directory to preserve the checked-in file.

```sh
build=$(mktemp -d)
examples/dispatch/build.sh "$build"
for arch in arm64 arm64e; do
  xcrun nm -n "$build/$arch" | xcrun swift-demangle --compact > "$build/$arch.names"
  xcrun otool -tvV "$build/$arch" | xcrun swift-demangle --compact > "$build/$arch.asm"
done
python3 -m unittest -v tests.test_swift_metadata
```

Toolchain changes can move addresses and alter instruction sequences. Use the rebuilt `.names` and `.asm` files for the matching `$build/DispatchUniversal`. The macOS test compares descriptor and witness addresses from a fresh stripped build against its own unstripped symbols.
