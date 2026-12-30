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

docs: docs-check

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

test-native: build-app-local

test-local: test

check: lint typecheck docs-check check-generated test-portable

check-local: check

test-architecture:
    python3 -B -S -m unittest -v tests.phase0.test_architecture tests.phase0.test_identity

benchmark *args:
    {{run}} python -m tools.engineering.benchmark {{args}}

benchmark-smoke:
    {{run}} python -m tools.engineering.benchmark --sizes 4 --repeats 2
