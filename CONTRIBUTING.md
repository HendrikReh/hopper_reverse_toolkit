# Contributing to Hopper

The [engineering specification](docs/engineering/specification.md) describes the target architecture. This guide describes the working Phase 0 tools. Find work with `bd ready --label hrt-engineering --type task` and inspect the issue before claiming it. Keep current task state in Beads.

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
| `just check-local` | Ruff lint and format checks, Pyright, local Markdown targets, generated sections and portable tests |
| `just format` | Fix and format new modules, engineering tools and Phase 0 tests only |
| `just generate` and `just check-generated` | Update embedded copies with tools/sync_hopper.py and check for drift |
| `just test-architecture` | Check dependency direction, cycles and schema 1 identity without site packages |
| `just test-compatibility` | Read [frozen fixtures](tests/fixtures/compatibility/README.md) using the standard library |
| `just test-mcp` | Run the full MCP tests with the SDK installed on a Mac |
| `just test-local` and `just coverage` | Full pytest discovery, optionally measuring canonical branches |
| `just build-app-local` | Build and check an ad hoc Apple Silicon package in build/local |
| `just benchmark-smoke` and `just benchmark` | Exercise the [performance corpus](docs/engineering/baseline.md) in temporary workspaces |

Equivalent commands include `uv run --locked --all-groups python -m pytest -q -rsx`, `uv run --locked --all-groups pyright`, `python3 tools/sync_hopper.py` and `python3 -B tools/build_app.py --local`. Existing `python3 -m unittest` remains available. The property test skips when Hypothesis is unavailable. Use the portable subset from the [README](README.md#development) on other hosts.

## Ownership during extraction

| Current source | Responsibility and destination |
|---|---|
| src/hopper_core/reports.py | Canonical schema 1 ID validation and digest encoding. The generator embeds this section in _workspace.py and then hopper_toolkit.py. |
| _apple.py and hopper_explain_call.py | Image selection and instruction semantics moving to binary and architecture modules |
| _expressions.py, _scenarios.py, _result_flow.py and _dispatch.py | Expression, correlated outcome and dispatch analysis moving to providers |
| _investigation.py and _workspace.py | Historical readers and workspace operations moving to report and persistence modules |
| hopper_review.py and hopper_mcp.py | Shared operations moving to services. CLI and transport entry points remain adapters. |
| investigations.py and macOS/ | Private bridge and native presentation. The bridge's dependency on MCP is recorded as legacy debt. |
| tools/sync_hopper.py | Build-time composition. Never edit generated copies of the report contract. |

Core code imports the standard library and other core modules only. Keep report contracts independent of persistence and adapters independent of each other. The AST check follows static imports including local and relative imports. It rejects cycles and compares legacy dependencies with an exact set. Delete an allowance when the corresponding import disappears. A new exemption requires architectural review. Dynamic imports require manual inspection.

To revise a consequential decision, add a numbered record in [docs/decisions](docs/decisions/0001-platform.md) explaining context, chosen contract, alternatives, consequences and a reason to revisit it. Link any superseded decision, update the [register](docs/engineering/decisions.md) and amend the affected Beads acceptance criteria.

## Validation boundaries

The portable CI job runs Python 3.10 and 3.13 on Linux. The Apple job requires arm64, Swift, Clang and dyld_info from the Apple command line tools. It runs the complete test suite including real MCP transport, measures branches and builds the local app. Both jobs use read-only repository permissions. Ad hoc packaging needs no distribution credentials. Release signing, notarization and publication are outside the PR workflow.

Ruff checks the new core, Phase 0 tests and engineering scripts. Pyright checks the core and Markdown checker in strict mode with a Python 3.10 target. Migrate additional files into this baseline as ownership moves. Coverage excludes tests, tooling and the ten mixed generated script files. This omits canonical logic still in those scripts. Report it as partial coverage during extraction. The proposed targets in [qualification](docs/engineering/qualification.md) remain advisory until measured.

The three expected failures exercise actual unresolved defects. A surprising pass means the corresponding test should become a normal regression test when its repair lands. Never refresh the historical files to make a regression pass.
