# Dispatch variants

These source fixtures exercise edge cases beyond [DispatchUniversal](../README.md). On macOS with Apple Command Line Tools, build optimized arm64 and arm64e pairs in a temporary directory. Each `.stripped` file comes from the adjacent executable with symbols. All checks use static analysis.

```sh
work=$(mktemp -d)
examples/dispatch/variants/build.sh "$work"
python3 - "$work" <<'PY'
import sys
from pathlib import Path
from tests.test_dispatch_variants import compiler_key
from hopper_explain_call import AnalysisContext

work = Path(sys.argv[1])
for arch in ("arm64", "arm64e"):
    _, sites = compiler_key(work, arch)
    with AnalysisContext(work / (arch + ".stripped"), arch) as ctx:
        for name, calls in sites.items():
            for site in calls:
                report = ctx.explain(site)
                print(arch, name, hex(site), report.get("dispatch"))
PY
```

The test helper takes function bounds from `nm -n` and `swift-demangle`, then locates register calls in the corresponding stripped disassembly from `otool -tvV`. Recompute the addresses for each build.

- Only `Preview` and `Poster` reach `viaRendering`. The third `Rendering` conformer, `Unrelated`, reaches only `viaOther`. Check the candidates at each site separately.
- `Preview` conforms to three protocols. Compare `viaInherited` for `Captioning`, `viaGeneric` for a generic constraint and `viaAssociated` for a primary associated type.
- `viaNested` invokes an escaping closure and then calls the closure it returns.
- `via_multiple` calls through the secondary `Canvas` base of `Duplex`. Look for the adjustment thunk in the symbol key. An analyzer limited to simple RTTI should leave the target unknown.

Run `python3 -B -m unittest -v tests.test_dispatch_variants` from the repository root to rebuild both pairs and compare their stripped metadata and call sites with the compiler output.
