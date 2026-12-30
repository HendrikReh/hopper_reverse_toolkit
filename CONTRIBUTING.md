# Contributing to Hopper

The [engineering specification](docs/engineering/specification.md) describes the target architecture. This guide describes the current development tools. Find work with `bd ready --label hrt-engineering --type task` and inspect the issue before claiming it. Keep current task state in Beads.

## Reproducing the environment

Use Python 3.10 or later. CI bootstraps uv 0.10.11 and just 1.43.1. From a clean source checkout run the following commands.

```sh
just setup
just check-local
just test-compatibility
```

Setup runs `uv sync --locked --all-groups`. The development group supplies pytest, Hypothesis, Ruff, coverage and Pyright. The docs group supplies the Markdown parser. The MCP group tracks the SDK range in `requirements-mcp.txt` for the installed app. When changing that range, update both inputs and rebuild the lock. The toolkit and menu scripts still run without those groups.

Each checkout owns its .venv, build, .coverage and test caches. Do not copy a virtual environment between checkouts. Use a fresh checkout for a second simultaneous build. uv can share its download cache. Use `just --list` to see the recipes.

| Recipe | Purpose |
|---|---|
| `just check-local` | Ruff lint and format checks, Pyright, local Markdown targets, generated scripts and portable tests |
| `just format` | Fix and format new modules, engineering tools and Phase 0 tests only |
| `just generate` and `just check-generated` | Build all ten scripts with tools/sync_hopper.py and check for drift |
| `just test-architecture` | Check dependency direction, cycles and schema 1 identity without site packages |
| `just test-compatibility` | Read [frozen fixtures](tests/fixtures/compatibility/README.md) using the standard library |
| `just test-mcp` | Run the full MCP tests with the SDK installed on a Mac |
| `just test-local` and `just coverage` | Full pytest discovery, optionally measuring canonical branches |
| `just build-app-local` | Build and check an ad hoc Apple Silicon package in build/local |
| `just docs` and `just docs-serve` | Build and inspect the handbook locally |
| `just qualify-local` | Exercise [qualification checks](docs/engineering/qualification.md#local-qualification-procedure) on Apple Silicon |
| `just release-check-local` | Qualify a clean checkout and verify a local ad hoc inventory without deployment |
| `just search-study-local` | Measure native late matches, verified JSON fallback and the disposable [SQLite comparison](docs/decisions/0004-workspace.md#complete-sidebar-search) on macOS |
| `just benchmark-smoke` and `just benchmark` | Exercise the [performance corpus](docs/engineering/baseline.md) in temporary workspaces |

Equivalent commands include `uv run --locked --all-groups python -m pytest -q -rsx`, `uv run --locked --all-groups pyright`, `python3 tools/sync_hopper.py` and `python3 -B tools/build_app.py --local`. Existing `python3 -m unittest` remains available. The property test skips when Hypothesis is unavailable. Use the portable subset from the [README](README.md#development) on other hosts.

## Local handbook

Use Python 3.11 or later for Zensical. Run `just docs` or `uv run --locked --all-groups python -m tools.engineering.site`. Open the version directory with `just docs-serve` at <http://127.0.0.1:8000/>. Python 3.10 supports `just docs-check` for source checks.

The local build stages the walkthroughs from their repository paths. It generates CLI help and the report schema, runs the archived decision example, and checks links, assets and anchors before replacing the version directory. Zensical provides search, navigation, Mermaid support and light and dark palettes. Browser rendering of diagrams can depend on JavaScript availability. Use the Markdown sources for an offline reading copy. Site deployment is separate.

## Source ownership

| Source | Responsibility |
|---|---|
| `src/hopper_core/` | Versioned readers, report IDs, claim and evidence contracts, disclosure, limits, provider registry and shared presentation |
| `src/hopper_core/binary.py` and `architectures/arm64.py` | Instruction spans, branch targets, memory operations and register effects |
| `src/hopper_core/analysis/` | Correlated outcomes, memory lifetimes, function summaries and context-specific reuse |
| `_apple.py`, `_dispatch.py` and `_swift_metadata.py` | Image selection, Apple tools, dispatch and metadata |
| `_expressions.py`, `_scenarios.py`, `_swift_layout.py` and `_result_flow.py` | Bounded evaluation, replay, Swift fields and return calculations |
| `_investigation.py` and `_workspace.py` | Investigation verification and local persistence |
| `_services.py` | Shared bindings for the review CLI, MCP server and native bridge |
| `adapters/hopper/` | Host bindings, trace execution, selection and analysis views, menu actions and exporter helpers |
| `adapters/hopper/entries/` | Ten launchers with their original CLI and menu behavior |
| `tools/sync_hopper.py` | Ordered source manifest and complete standalone builds |

Each generated file lists the source modules it embeds. Edit those modules and regenerate the entire file. The generator removes module docstrings and local imports supplied by the bundle. Keep import-time dependencies explicit and put the entry point last. Run `python3 tools/sync_hopper.py --out build/scripts` to stage a clean build and add `--check` to detect missing or changed files. The [installer](tools/install_hopper.py) retains the menu filenames and backs up changed scripts during an explicit upgrade.

The [registry](src/hopper_core/providers.py) maps built-in kinds to schema readers, input types and operations. When extending it, add the source binding in `_services.py` and exercise validation, unsupported requests, disclosure and evidence ordering. A workspace supplies data only. Keep its path off the module search path.

Core code imports the standard library and other core modules only. Keep report contracts independent of persistence and adapters independent of each other. The AST check follows static imports including local and relative imports. It rejects cycles and compares legacy dependencies with an exact set. Delete an allowance when the corresponding import disappears. A new exemption requires architectural review. Dynamic imports require manual inspection.

To revise a consequential decision, add a numbered record in [docs/decisions](docs/decisions/0001-platform.md) explaining context, chosen contract, alternatives, consequences and a reason to revisit it. Link any superseded decision, update the [register](docs/engineering/decisions.md) and amend the affected Beads acceptance criteria.

## Validation boundaries

The portable CI job runs Python 3.10 and 3.13 on Linux. The Apple job requires arm64, Swift, Clang and dyld_info from the Apple command line tools. It runs the complete test suite including real MCP transport, measures branches and builds the local app. Both jobs use read-only repository permissions. Ad hoc packaging needs no distribution credentials. Release signing, notarization and publication are outside the PR workflow.

Ruff checks the new core, Phase 0 tests and engineering scripts. Pyright checks the core and Markdown checker in strict mode with a Python 3.10 target. Migrate additional files into this baseline as ownership moves. Coverage excludes tests, tooling and the ten generated script files. Execution inside embedded copies does not count toward coverage of the canonical source modules. The proposed targets in [qualification](docs/engineering/qualification.md) remain advisory until measured.

The three Phase 0 reproductions now run as ordinary regressions. Never refresh the historical files to make a regression pass.
