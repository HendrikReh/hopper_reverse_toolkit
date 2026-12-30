# Analysis and evidence contract

[Specification](specification.md) · [Decision register](decisions.md) · [Validation](qualification.md)

A result is exhaustive only within a declared scope whose reachable alternatives are covered under the recorded assumptions. The engine may report a supported candidate even when other outcomes remain unknown. A consumer must never silently discard the unknown remainder.

## Identity and compatibility

| Independent version | Determines |
|---|---|
| Toolkit | Shipped application and adapter behavior |
| Report schema | Wire shape, canonical encoding, evidence identifiers and compatible readers |
| Analysis | Interpretation rules, supported effects, summary and normalization semantics |
| Workspace | Membership, storage layout, transaction protocol and migration |

The analysis contract records slice identity, architecture, address mapping, selected site, relevant document annotations and state, caller, register and before/after position where applicable, options, provider and analysis versions, effective budgets and relevant external tool versions. Exclude timestamps, elapsed time, process IDs, cache state and diagnostics from semantic identity. Include explicit incomplete outcomes. A time-limited run with a different stopping point is a different result.

Use typed values internally. `ImageIdentity` includes the slice digest, UUID where applicable, CPU and subtype, format, architecture, preferred base and slice size. `Address` carries a coordinate system. Convert a mapped document site to a preferred virtual address by adding the preferred base and subtracting the document base. Validate bounds and mapping. Keep object slice offsets separate from container positions. A matching extracted slice may have a different container offset.

### Citation protocol

1. Validate the applicable schema before canonicalization. Require bounded, unambiguous JSON with unique keys, typed numbers and valid coordinates. Preserve ordered sequences, including outcome tuples. Give semantically unordered collections deterministic sort keys and tie-breakers. Freeze encoding and test vectors for each schema.
2. Identify an evidence item by its canonical source, slice or source-record identity, typed location, observed bytes where present, semantic operation and applicable provenance. Localized labels and object-key insertion order cannot determine its ID. Disambiguate records that share an address but describe different evidence.
3. Identify the report from its canonical immutable content, including relevant contract fields, outcomes, references, assumptions and unresolved facts. Keep analyst notes and operational state outside this identity. Never reinterpret an old digest using a new canonicalization rule.
4. Assign human references by a versioned priority order. Put the selected operation first where present, followed by ordered effects and supported consumers, then remaining dependencies in deterministic order with stable IDs breaking ties. Deduplicate identical evidence. Resolve numbering before filtering, paging or transport projection. A redacted view preserves authorized reference numbers and explicitly marks omissions.
5. A new citation carries report ID, evidence ID, step number, typed location and available bytes. Resolve by ID and check supporting data. A number alone is insufficient to identify historical evidence when ordering is unknown.

**Regression fixture.** The bundled call at `0x1000014c0` has report ID beginning `11fe7f5e`. Step 4 referred to `0x1000014cc` in the original and `0x100001484` after key sorting. Both verified. New renderings must agree after permutation. For a legacy citation use preserved historical order or unique corroborating evidence such as address, instruction and bytes. If unresolved, display ambiguity and preserve the original citation. Never silently assign the new step to an old note.

Keep documented historical readers. Migration is explicit, preserves original content and provenance and tests older optional fields. A changed interpretation requires an analysis version change. Incompatible encodings require a schema or protocol change. Additive fields must preserve semantics. Publish a replacement and removal schedule before retiring an interface.

## Bounding interpretation

| Model | Required behavior |
|---|---|
| Semantic operation | Retain original instruction bytes and location. Model register reads and writes, loads, stores, arithmetic, comparisons, selects, branches, calls, returns and unknown effects only within supported patterns. |
| Abstract value | Distinguish unreachable, constant, typed address, symbolic expression, bounded interval, finite alternative set, conditional value and unknown. Carry width, signed interpretation, dependencies, assumptions and limits. Introduce representations as supported operations need them. |
| Join | Ignore unreachable predecessors. Preserve equal facts. Retain finite alternatives and correlated guards within budget. A known value joined with an unrestricted unknown retains the known candidate for display and an unrestricted remainder for reasoning. A widened range cannot establish that every interior value occurs. |
| Effects | Preserve proven independent facts. Replace written definitions and invalidate dependent flags and memory. Apply known calling-convention effects to opaque calls and weaken possibly modified storage. Unknown control transfers prevent exhaustive downstream claims. |
| Storage | Key facts by region or allocation, frame or lifetime, offset, width and last writer. Establish must-alias, may-alias or no-alias for supported stack, object, Swift field, closure, global and paired access patterns. On possible overlap invalidate affected facts or retain an explicit condition. Test partial writes and reused frames. |
| Predicate | Bind a condition to its producer, consumed definitions, flags or bit, relevant context and lifetime. Two users of unchanged flags may correlate. A redefined register or intervening flags write breaks that inference. |
| Outcome | Carry a tuple of outputs with guards, receiver, candidate, caller, relevant fields and captures, assumptions and evidence. Preserve joint rows through transformations, comparisons, projections and summaries. |
| Candidate | Include mechanism, site, caller, receiver, declared type, protocol or method, witness table, slot, entry, implementation and capture context where relevant. Match applicable fields consistently. An ambiguous legacy selection must say so and cannot authorize a candidate-specific proposal. |
| Summary | Record input and memory dependencies, outputs, effects, nested calls, assumptions, completeness and evidence. Specialize only under matching definitions and context. Bound recursive expansion and retain an explicit unresolved remainder at limits. |

For StateUniversal at `0x1000014cc`, the shared comparison supports **(2, 3)** and **(7, 9)**. Do not construct **(2, 9)** or **(7, 3)** from independent register sets. If another path invokes an opaque function, keep the two supported rows and mark the extra path unresolved. The full investigation retains all alternatives even when a selected-candidate view narrows the calculation.

## Claims, uncertainty and comparison

Store a bounded dependency graph with resolvable claim, assumption and evidence IDs. Represent recursive dependencies with bounded references or explicit truncation. Validate dangling references, depth, cycles and size before expansion. A reader must be able to trace a finding to supporting observations and determine which findings rely on an assumption. Analyst acceptance belongs to the investigation and never changes the original claim.

| Dimension | Semantics |
|---|---|
| Evidence class | Observed binary fact, externally recorded event, supported derivation, hypothesis or unknown. Map to the existing confirmed, recorded, inferred, candidate and unknown vocabulary where applicable. Keep analyst interpretation separate. |
| Completeness | Complete within declared scope, partial with unresolved paths, truncated by a named limit, or unavailable due to missing inputs. |
| Verification | Show structural validity, content integrity, binary match, analysis reproduction, provenance and author authentication separately. Reproduction may be unverified, reproduced, changed, stale or incompatible. A digest alone does not establish authorship. |

A verified crash instruction cannot establish that macOS recorded the right runtime values or prove a cause. An observed execution demonstrates a particular outcome. Avoid numerical confidence claims without independent calibration.

An unknown includes a reason code, last established fact if any, affected claims, supporting steps and useful next evidence. For example, an opaque call between field initialization and a load may leave the receiver known and the returned value unknown. Cite initialization, call and load and identify the missing memory-effect information.

Comparison reports movement and identity separately from changed observations, guard ambiguity, assumptions, coverage, provider version, settings, caller and source differences. Keep legacy summary fields and conservative change signaling. If both engine and binary changed, report attribution as indeterminate unless comparable reanalysis supports a stronger statement. Offer explicit reanalysis under matching contracts without replacing historical results.
