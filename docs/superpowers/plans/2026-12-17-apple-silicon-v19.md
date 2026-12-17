# Apple silicon v1.9 implementation plan

**Goal** — Explain a function or branch from its instructions, retain uncertainty through diagrams and make evidence navigable in Hopper.

**Architecture** — A per-slice analysis context shares immutable facts and verifies live bytes. Query-specific flow state stays local. Generate self-contained menu copies with tools/sync_hopper.py. Keep raw graph data intact alongside opt-in logical views.

**Scope** — Approved v1.9 proposal. Python 3.10+, standard library, arm64 and arm64e, no server or executable launch. Keep version 1 JSON backwards compatible. Native Swift dispatch resolution remains future work.

## Work and verification

- [x] Add failing tests in tests/test_explain_function.py for shared context, verified callers and both PreviewUniversal slices. Implement AnalysisContext(path, arch=None, document=None) in hopper_explain_call.py. Index starts and direct calls once, bound memory and reuse fixups. Verify a changed instruction raises ValueError.
- [x] Test explain_branch(path, address, arch=None, document=None, caller=None) for tbz at 0x100000eb8, flag conditions, csel and unresolved loops. Implement register, origin, flags, outcomes and destinations with evidence.
- [x] Test explain_function with any interior address. Require renderPage:, page 3, 193 and 1537 as conditional results on each slice. Implement bounded return tracing, tail recognition, call and branch summaries, references, JSON and Markdown. Leave unproven results unknown.
- [x] Add tests for physical and logical graph output. Implement enrichment using matching call reports and original reference groups. Render edge kind, confidence, evidence and site in Mermaid and GraphML. Preserve unresolved edges and caller counts.
- [x] Build DispatchUniversal from reviewed sources. Test stripped arm64/arm64e descriptors and malformed offsets. Expose bounded Swift metadata through the function report.
- [x] Install eight standalone scripts into an isolated folder. Exercise navigation, caller selection, cancellation, exports and reviewed proposals. Verify CLI parity, documentation, screenshots and version consistency.

Run python3 -B -m unittest -q, Ruff and git diff --check. Validate the menu commands in Hopper using copies of the samples. Review incomplete coverage, cache lifetime, rebase handling, caller conflicts and candidate edges before handoff.
