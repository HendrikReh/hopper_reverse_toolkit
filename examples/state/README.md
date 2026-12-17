# StateUniversal

[Open the illustrated Hopper walkthrough](../../docs/state-universal.md)

Open [StateUniversal](../StateUniversal) in Hopper to follow a quote through Swift and C. The executable contains stripped, optimized arm64 and arm64e slices. You can check the addresses and calculations without running it.

Start at the call from `invoice` to `subtotal`. Follow the argument 5 into `rate`, which shifts it left by three bits. The two callers add 3 and 2 as they return. The result is **45**. Now find the other call to `subtotal`, in `band`. Its input depends on `--rush`. One comparison of the result controls both the zone and the lane.

## Address card

These virtual addresses use the original base of `0x100000000`. The two architecture columns refer to the checked-in executable. Use the instructions below to find the corresponding sites in a new build.

| Instruction or entry | arm64 | arm64e | What to check |
|---|---|---|---|
| `main` calls `invoice` | `0x100000ea8` | `0x100000f58` | The return value appears first on output line 4. |
| `invoice` entry | `0x10000135c` | `0x100001494` | Sets `w0` to 5. |
| `invoice` calls `subtotal` | `0x100001368` | `0x1000014a4` | Adds 2 to the returned 43. |
| `subtotal` calls `rate` | `0x10000134c` | `0x100001484` | Adds 3 to the returned 40 for this caller. |
| `rate` entry | `0x10000133c` | `0x100001470` | Multiplies the input by 8. |
| `band` calls `subtotal` | `0x100001380` | `0x1000014c0` | The input is 3 or 5. The subtotal is 27 or 43. |
| `band` compares `x0` with 31 | `0x10000138c` | `0x1000014cc` | Signed greater than 31 implements `>= 32`. |
| Select zone | `0x100001390` | `0x1000014d0` | `x0` receives 2 or 7. |
| Select lane | `0x10000139c` | `0x1000014dc` | `x1` receives 3 or 9 from the same condition. |

Try the call and one of its consumers from the repository root.

```sh
python3 hopper_explain_call.py examples/StateUniversal 0x1000014a4 --arch arm64e
python3 hopper_explain_branch.py examples/StateUniversal 0x1000014d0 --arch arm64e
```

### State and dispatch

[main.swift](main.swift) reads the flags and passes the selected values to [Quote.swift](Quote.swift) and [Ledger.c](Ledger.c). The last column describes the source behavior. At an indirect call the static evidence can leave the destination open.

| Instruction or entry | arm64 | arm64e | What to check |
|---|---|---|---|
| `chooseQuote` entry | `0x100001080` | `0x100001148` | One `tst` controls three `csel` instructions for units, price and fee. |
| `quoteTotal` entry | `0x1000010ac` | `0x100001174` | Reads the three Swift fields at offsets 0, 8 and 16. Returns units × price + fee. |
| `viaPricing` calls a witness | `0x100001120` | `0x1000011f8` | `Standard` adds the fee to units × price. `Express` adds two units before multiplying. The caller adds 1. |
| `viaCourier` calls `charge` | `0x100001250` | `0x100001364` | Adds units and fee. The override also adds a surcharge of 4. The caller adds 1. |
| `PriorityCourier.charge` entry | `0x100001214` | `0x100001314` | Reads the inherited fee and its own surcharge from `x20 + 16` and `x20 + 24`. |
| `viaCapture` calls its closure | `0x10000127c` | `0x100001398` | The closure captures price. The result including the caller is units + 2 × price + 1. |
| `viaEscaping` calls its closure | `0x100001304` | `0x100001438` | `makeAdjustment` returned a closure capturing fee. The result including the caller is 2 × units + fee + 2. |
| `couponValue` selects an optional payload | `0x100001320` | `0x100001454` | Uses 0 for `nil` or the payload 6. |
| `applyDiscount` selects an enum payload | `0x100001330` | `0x100001464` | Subtracts 0 for `.none` or 6 for `.amount(6)`. |
| `ledger_net` entry | `0x10000158c` | `0x1000016d4` | Reads the same offsets in a C [Ledger](Ledger.h). Returns units × price − fee. |
| `run_callback` selects a C callback | `0x1000015cc` | `0x100001724` | Chooses `pack` or `insure` before a tail call to `via_callback`. |
| `via_callback` calls through `x1` | `0x1000015a8` | `0x1000016f4` | `pack` adds price and fee. `insure` adds units and fee. The caller adds 1. |

Use the last few rows as checks on uncertainty. The same load offsets fit both `Quote` and `Ledger`. The optional and the enum also use similar tag checks. A load or a tag alone cannot identify the type. The escaping closure passes through stored state, and the callback arrives through a tail call. Keep an unresolved result when the available evidence ends there.

## Check the arithmetic

Without `--rush`, the quote has 3 units at 4 each and a fee of 2. With `--rush`, it has 5 units at 8 each and a fee of 9. Adding `--coupon` changes only line 3. Each row gives the output for one invocation.

| Flags | Quote, pricing, courier | Closures | Coupon, discounted total | Invoice, zone, lane | C net, callback |
|---|---|---|---|---|---|
| None | `14 15 6` | `12 10` | `0 14` | `45 2 3` | `10 7` |
| `--coupon` | `14 15 6` | `12 10` | `6 8` | `45 2 3` | `10 7` |
| `--rush` | `49 57 19` | `22 21` | `0 49` | `45 7 9` | `31 15` |
| `--rush --coupon` | `49 57 19` | `22 21` | `6 43` | `45 7 9` | `31 15` |

## Verify and rebuild

The checked-in executable uses Apple Swift 6.4.2, module `StateDemo`, the macOS 27.2 SDK and a macOS 15.0 deployment target. Run these checks from the repository root on macOS with Apple Command Line Tools.

```sh
shasum -a 256 examples/StateUniversal
xcrun lipo -info examples/StateUniversal
xcrun dwarfdump --uuid examples/StateUniversal
```

| Identity | Value |
|---|---|
| Whole-file SHA-256 | `d4d3c712da64f3e28685348f8071e58c138a2fcb728ca7b843124591a3d24720` |
| arm64 UUID | `A402E936-5A5E-364A-9200-51A7C3CEE6E8` |
| arm64e UUID | `5B5431F2-CF02-3AED-A9D8-DC3FB835CBA5` |

[build.sh](build.sh) compiles each architecture, keeps the unstripped executable as a symbol key, strips a copy with `strip -S -x` and combines the copies with `lipo`. Use a fresh directory to preserve the checked-in sample.

```sh
build=$(mktemp -d)
examples/state/build.sh "$build"
for arch in arm64 arm64e; do
  xcrun nm -n "$build/$arch" | xcrun swift-demangle --compact > "$build/$arch.names"
  xcrun otool -tvV "$build/$arch" | xcrun swift-demangle --compact > "$build/$arch.asm"
done
python3 -m unittest -v tests.test_state_sample
```

A different toolchain can change the code, UUIDs and addresses. Use the matching `.names` and `.asm` files for a rebuilt executable. The tests compare the rebuilt stripped slices with their own compiler symbols. On Apple silicon they also run the fresh build with all four flag combinations.
