# Applying reviewed annotations

[Install the Scripts menu](preview-universal.md#install-the-scripts-menu) · [Apply Annotations with PreviewUniversal](preview-universal.md#apply-annotations)

Run **Scripts → Apply Annotations** and choose the proposal JSON. The script validates the full batch and logs the preview before offering **Cancel** or **Apply**. The active document must stay the same. You can also call `preview_annotations(document, payload)` or `apply_annotations(document, payload)` directly. The latter runs validation and applies the changes without a dialog.

## Mach-O proposals in 1.7.0

Start with **Save comment proposal** in [Explain This Call](hopper_explain_call.md). Review the generated file. Keep its `schema_version` (integer `1`), complete `image` object and record preconditions intact. Only edit the proposed comment text. The importer refuses an unidentified Mach-O payload, including address-only files created before 1.7. Re-export from the original build.

Each record has the following fields in addition to the proposed value.

| Field | Meaning |
|---|---|
| `address` | Unsigned address in the source document, in decimal or hex |
| `offset` | Address minus the source image's mapped header address |
| `expected_bytes` | Four original bytes at this location, in memory order as eight hexadecimal digits |
| `expected_value` | Value recorded before the edit, or JSON null for an absent value |

The following record illustrates the contents of the `inline_comments` array for one arm64e build. Use the actual image and values from your report.

```json
{
  "address": "0x100001090",
  "offset": "0x1090",
  "expected_bytes": "cc000094",
  "expected_value": null,
  "comment": "Sends renderPage:"
}
```

For procedure entries, the metadata export includes `annotation_context` when it can read four bytes. Copy the entry point, offset, expected bytes and the current value for the relevant category. An unreadable current value cannot authorize replacing existing text. For an entry that already has a comment, review the old and new values in Hopper before accepting the change.

| Category | Proposed field | Existing value |
|---|---|---|
| `labels` | `name` | Current label |
| `comments` | `comment` | Prefix comment |
| `inline_comments` | `comment` | Inline comment |
| `tags` | `tag` | Tag name if already present, else null |
| `colors` | `color` as an unsigned 32-bit integer or hex string | Unsigned color integer or null |
| `bookmarks` | Optional `name` | Bookmark name, empty string for an unnamed bookmark, or null |

## Import checks

The importer compares the UUID, CPU type and full subtype, architecture, preferred base and slice SHA-256 with the current file and verifies that the mapped header matches the selected slice. It resolves addresses from the current base and checks bytes and prior values. A different build, slice, duplicate edit, stale value, unmapped address or active analysis blocks the batch. Identical edits are skipped.

After confirmation the importer validates again, rechecks individual records before writing, logs completed changes and refreshes the view. Hopper's setters are independent. If a setter fails mid-batch, earlier edits may remain. Review the log before retrying.

Legacy address-only payloads remain available for other file formats. They receive address and value validation and an explicit warning in the preview. They lack the Mach-O identity and conflict checks.
