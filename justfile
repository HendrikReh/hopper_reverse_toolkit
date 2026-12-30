# All mutable outputs stay inside this checkout. Only the uv download cache is shared.
export UV_PROJECT_ENVIRONMENT := justfile_directory() / ".venv"
export COVERAGE_FILE := justfile_directory() / ".coverage"
export UV_LINK_MODE := "copy"
run := "uv run --locked --all-groups"

default:
    @just --list

setup:
    uv sync --locked --all-groups

lint:
    {{run}} ruff check .
    {{run}} ruff format --check .

format:
    {{run}} ruff check --fix .
    {{run}} ruff format .

typecheck:
    {{run}} pyright

docs-check:
    {{run}} python tools/engineering/docs.py

docs:
    {{run}} python -m tools.engineering.site

docs-serve: docs
    {{run}} python -m http.server 8000 --bind 127.0.0.1 --directory build/site/$(python3 -B -c 'import hopper_toolkit as h; print(h.VERSION)')

oracle:
    mkdir -p build
    {{run}} python -m tools.engineering.oracle > build/oracle.json

generate:
    python3 tools/sync_hopper.py

check-generated:
    python3 -B -S tools/sync_hopper.py --check
    {{run}} ruff check --isolated --select F821 --config 'builtins = ["Document"]' hopper_explain_*.py hopper_export_*.py hopper_apply_annotations.py hopper_toolkit.py

test-portable:
    {{run}} python -m pytest -q -rsx tests/test_hopper_tools.py tests/test_apple.py tests/test_value_flow.py tests/test_install.py tests/phase0

test-compatibility:
    python3 -B -S -m unittest -v tests.phase0.test_baseline

test-mcp:
    {{run}} python -m pytest -q -rs tests/test_mcp.py

test:
    {{run}} python -m pytest -q -rsx

coverage:
    {{run}} coverage run -m pytest -q -rsx
    {{run}} coverage report

build-app-local:
    python3 -B tools/build_app.py --local

test-native:
    python3 -B tools/test_macos_release.py
    just build-app-local

qualification-gates:
    mkdir -p build
    {{run}} coverage json -o build/coverage.json
    {{run}} python -m tools.engineering.benchmark --repeats 5 > build/qualification.jsonl
    {{run}} python -m tools.engineering.gates

qualify-local: check-local test-compatibility docs oracle coverage qualification-gates test-native

inventory-local:
    {{run}} python -B -m tools.engineering.inventory --app build/local/Hopper-Investigations-*-arm64.zip
    {{run}} python -B -m tools.engineering.inventory --verify

release-check-local: qualify-local inventory-local

test-local: test

check: lint typecheck docs-check check-generated test-portable

check-local: check

test-architecture:
    python3 -B -S -m unittest -v tests.phase0.test_architecture tests.phase0.test_identity

benchmark *args:
    {{run}} python -m tools.engineering.benchmark {{args}}

search-study-local:
    mkdir -p build
    {{run}} python -m tools.engineering.search_study > build/search-study.jsonl

benchmark-smoke:
    {{run}} python -m tools.engineering.benchmark --sizes 4 --repeats 2
