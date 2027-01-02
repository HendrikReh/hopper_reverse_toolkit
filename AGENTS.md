# Agent Instructions

This project uses **bd** (beads) for issue tracking. Run `bd prime` for full workflow context.

> **Architecture in one line:** Issues live in a local Dolt database
> (`.beads/dolt/`); cross-machine sync uses `bd dolt push/pull` (a
> git-compatible protocol), stored under `refs/dolt/data` on your git
> remote — separate from `refs/heads/*` where your code lives.
> `.beads/issues.jsonl` is a passive export, not the wire protocol.
>
> See [sync-concepts](https://github.com/gastownhall/beads/blob/main/docs/core-concepts/sync-concepts.md)
> for the one-screen overview and anti-patterns (don't treat JSONL as the
> source of truth; don't `bd import` during normal operation; don't
> reach for third-party Dolt hosting before trying the default).

## Quick Reference

```bash
bd ready              # Find available work
bd show <id>          # View issue details
bd update <id> --claim  # Claim work atomically
bd close <id>         # Complete work
bd dolt push          # Push beads data to remote

# Toolkit checks, tests & macOS app build
python3 tools/sync_hopper.py
python3 -m unittest discover -s tests
python3 -B tools/test_macos_release.py
python3 tools/install_hopper.py --check
python3 tools/build_app.py --local   # ad-hoc local app build (omit --local for signed & notarized release)
```

## Architecture & Conventions

- **11 standalone Hopper 6 Scripts menu entries**: Every file registered in `tools/install_hopper.py` (`SCRIPTS`) runs standalone inside Hopper 6 without sibling imports. Shared sections are synchronized from canonical source modules (`_apple.py`, `_dispatch.py`, `_expressions.py`, `_investigation.py`, `_result_flow.py`, `_scenarios.py`, `_swift_layout.py`, `_swift_metadata.py`, `hopper_explain_call.py`, `hopper_explain_branch.py`, `hopper_explain_function.py`, `hopper_export_callgraph.py`, `hopper_export_metadata.py`) into standalone scripts (including `hopper_toolkit.py` and `hopper_audit_privacy_imports.py`) via `python3 tools/sync_hopper.py`. Always run `python3 tools/sync_hopper.py` after editing shared modules; unit tests enforce parity.
- **Native macOS app (`macOS/` + `investigations.py`)**: SwiftUI/AppKit macOS 14+ Apple Silicon app (`Hopper Investigations.app`) backed by local Python workspace tools (`_workspace.py`, `_review_page.py`, `hopper_crash.py`, `hopper_mcp.py`, `hopper_object.py`, `hopper_review.py`). `tools/build_app.py` embeds the current git commit in `Info.plist`, runs `tests/InvestigationChecks.swift`, and signs/notarizes via `tools/macos_release.py` when run without `--local`.
- **Release packaging**: Commit all changes on a clean working tree before running `python3 tools/build_app.py` so `Info.plist` records the exact release commit with `SourceModified = false`. Release assets are `Hopper-Investigations-<ver>-arm64.zip`, `Hopper-Toolkit-<ver>-Scripts.zip` (all 11 menu scripts under `Scripts/`), universal `Relocation.o`, and `SHA256SUMS.txt`. Keep the `gh-pages` branch (`docs/_config.yml`, `docs/_data/guides.yml`, `docs/index.html`, and synced `docs/*.md`) aligned with each release.
- **Mirroring**: `AGENTS.md` and `CLAUDE.md` are independent files — keep substantive project guidance aligned in both.

## Context Pointers

- **Privacy / credential Mach-O import auditor (CLI + Hopper 6 menu)** → [docs/hopper_audit_privacy_imports.md](docs/hopper_audit_privacy_imports.md)
- **Hopper Investigations Mac app & workspace model** → [docs/hopper_investigations.md](docs/hopper_investigations.md)
- **Read-only MCP companion** → [docs/hopper_mcp.md](docs/hopper_mcp.md)
- **Crash report explainer** → [docs/hopper_crash.md](docs/hopper_crash.md)
- **Shared Python helpers & sync rules** → [docs/_hopper_utils.md](docs/_hopper_utils.md)

## Non-Interactive Shell Commands

**ALWAYS use non-interactive flags** with file operations to avoid hanging on confirmation prompts.

Shell commands like `cp`, `mv`, and `rm` may be aliased to include `-i` (interactive) mode on some systems, causing the agent to hang indefinitely waiting for y/n input.

**Use these forms instead:**
```bash
# Force overwrite without prompting
cp -f source dest           # NOT: cp source dest
mv -f source dest           # NOT: mv source dest
rm -f file                  # NOT: rm file

# For recursive operations
rm -rf directory            # NOT: rm -r directory
cp -rf source dest          # NOT: cp -r source dest
```

**Other commands that may prompt:**
- `scp` - use `-o BatchMode=yes` for non-interactive
- `ssh` - use `-o BatchMode=yes` to fail instead of prompting
- `apt-get` - use `-y` flag
- `brew` - use `HOMEBREW_NO_AUTO_UPDATE=1` env var

<!-- BEGIN BEADS INTEGRATION v:1 profile:minimal hash:6ffdf896 -->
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
   bd dolt push
   git push
   git status
   ```
5. **Hand off** - Summarize changes, validation, issue status, and any blocked sync/commit/push step

**Critical rules:**
- Explicit user or orchestrator instructions override this Beads block.
- Do not commit or push without clear authority from the active profile or the current user request.
- If a required sync or push is blocked, stop and report the exact command and error.
<!-- END BEADS INTEGRATION -->

<!-- BEGIN BEADS CODEX SETUP: generated by bd setup codex -->
## Beads Issue Tracker

Use Beads (`bd`) for durable task tracking in repositories that include it. Use the `beads` skill at `.agents/skills/beads/SKILL.md` (project install) or `~/.agents/skills/beads/SKILL.md` (global install) for Beads workflow guidance, then use the `bd` CLI for issue operations.

### Quick Reference

```bash
bd ready                # Find available work
bd show <id>            # View issue details
bd update <id> --claim  # Claim work
bd close <id>           # Complete work
bd prime                # Refresh Beads context
```

### Rules

- Use `bd` for all task tracking; do not create markdown TODO lists.
- Run `bd prime` when Beads context is missing or stale. Codex 0.129.0+ can load Beads context automatically through native hooks; use `/hooks` to inspect or toggle them.
- Keep durable project facts in Beads via `bd remember` rather than in per-tool memory files, which fragment across accounts; per-operator preferences belong in your harness's own memory.

**Architecture in one line:** issues live in a local Dolt DB; sync uses `refs/dolt/data` on your git remote; `.beads/issues.jsonl` is a passive export. See https://github.com/gastownhall/beads/blob/main/docs/core-concepts/sync-concepts.md for details and anti-patterns.
<!-- END BEADS CODEX SETUP -->
