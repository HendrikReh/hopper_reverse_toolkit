# Project Instructions for AI Agents

This file provides instructions and context for AI coding agents working on this project.

<!-- BEGIN BEADS INTEGRATION v:1 profile:minimal hash:cdcea925 -->
## Beads Issue Tracker

This project uses **bd (beads)** for issue tracking. Run `bd prime` to see full workflow context and commands.

### Quick Reference

```bash
bd ready              # Find available work
bd show <id>          # View issue details
bd update <id> --claim  # Claim work
bd close <id>         # Complete work
```

### Rules

- Use `bd` for ALL task tracking — do NOT use TodoWrite, TaskCreate, or markdown TODO lists
- Run `bd prime` for detailed command reference and session close protocol
- Use `bd remember` for durable project facts — not per-tool memory files, which fragment across accounts; keep per-operator preferences in your harness's own memory

**Architecture in one line:** issues live in a local Dolt DB; sync uses `refs/dolt/data` on your git remote; `.beads/issues.jsonl` is a passive export. See https://github.com/gastownhall/beads/blob/main/docs/core-concepts/sync-concepts.md for details and anti-patterns.

## Agent Context Profiles

The managed Beads block is task-tracking guidance, not permission to override repository, user, or orchestrator instructions.

- **Conservative (default)**: Use `bd` for task tracking. Do not run git commits, git pushes, or Dolt remote sync unless explicitly asked. At handoff, report changed files, validation, and suggested next commands.
- **Minimal**: Keep tool instruction files as pointers to `bd prime`; use the same conservative git policy unless active instructions say otherwise.
- **Team-maintainer**: Only when the repository explicitly opts in, agents may close beads, run quality gates, commit, and push as part of session close. A current "do not commit" or "do not push" instruction still wins.

## Session Completion

This protocol applies when ending a Beads implementation workflow. It is subordinate to explicit user, repository, and orchestrator instructions.

1. **File issues for remaining work** - Create beads for anything that needs follow-up
2. **Run quality gates** (if code changed) - Tests, linters, builds
3. **Update issue status** - Close finished work, update in-progress items
4. **Handle git/sync by active profile**:
   ```bash
   # Conservative/minimal/default: report status and proposed commands; wait for approval.
   git status

   # Team-maintainer opt-in only, unless current instructions forbid it:
   git pull --rebase
   git push
   git status
   ```
5. **Hand off** - Summarize changes, validation, issue status, and any blocked sync/commit/push step

**Critical rules:**
- Explicit user or orchestrator instructions override this Beads block.
- Do not commit or push without clear authority from the active profile or the current user request.
- If a required sync or push is blocked, stop and report the exact command and error.
<!-- END BEADS INTEGRATION -->


## Build & Test

```bash
# Sync standalone Hopper scripts, run tests, check installed scripts & macOS release checks
python3 tools/sync_hopper.py
python3 -m unittest discover -s tests
python3 -B tools/test_macos_release.py
python3 tools/install_hopper.py --check
python3 tools/build_app.py --local   # ad-hoc local app build (omit --local for signed & notarized release)
```

## Architecture Overview

- **11 standalone Hopper 6 Scripts menu entries**: Every script listed in `tools/install_hopper.py` (`SCRIPTS`) runs standalone inside Hopper 6 without sibling imports. Canonical shared modules (`_apple.py`, `_dispatch.py`, `_expressions.py`, `_investigation.py`, `_result_flow.py`, `_scenarios.py`, `_swift_layout.py`, `_swift_metadata.py`, `hopper_explain_call.py`, `hopper_explain_branch.py`, `hopper_explain_function.py`, `hopper_export_callgraph.py`, `hopper_export_metadata.py`) are embedded into the standalone scripts (including `hopper_toolkit.py` and `hopper_audit_privacy_imports.py`) via `python3 tools/sync_hopper.py`.
- **Native macOS app (`macOS/` + `investigations.py`)**: SwiftUI/AppKit macOS 14+ Apple Silicon app (`Hopper Investigations.app`) backed by local Python workspace tools (`_workspace.py`, `_review_page.py`, `hopper_crash.py`, `hopper_mcp.py`, `hopper_object.py`, `hopper_review.py`).
- **Context pointers**:
  - Privacy / credential Mach-O import auditor (CLI + Hopper 6 menu) → [docs/hopper_audit_privacy_imports.md](docs/hopper_audit_privacy_imports.md)
  - Hopper Investigations Mac app & workspace model → [docs/hopper_investigations.md](docs/hopper_investigations.md)
  - Read-only MCP companion → [docs/hopper_mcp.md](docs/hopper_mcp.md)
  - Crash report explainer → [docs/hopper_crash.md](docs/hopper_crash.md)
  - Shared Python helpers & sync rules → [docs/_hopper_utils.md](docs/_hopper_utils.md)

## Conventions & Patterns

- Always run `python3 tools/sync_hopper.py` after editing shared modules; unit tests enforce standalone script parity.
- Always use non-interactive flags (`cp -f`, `mv -f`, `rm -rf`) in shell commands.
- Commit all changes on a clean working tree before running `python3 tools/build_app.py` so `Info.plist` embeds the exact release commit with `SourceModified = false`.
- Keep `gh-pages` (`docs/_config.yml`, `docs/_data/guides.yml`, `docs/index.html`, and synced `docs/*.md`) aligned with each release.
- Mirror substantive edits across both `AGENTS.md` and `CLAUDE.md`.
