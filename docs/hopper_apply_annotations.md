# hopper_apply_annotations.py

**Version**: 1.5.2
**Runs in**: Hopper (Scripts > Run Script)

## Purpose

Applies labels, comments, inline comments, tags, colors, and bookmarks back into the active Hopper document from a JSON payload. This is the write-back companion to the export scripts.

## Input

A JSON file with any combination of these top-level keys:

| Key | Record fields | Hopper API |
|---|---|---|
| `labels` | `address`, `name` | `setNameAtAddress` |
| `comments` | `address`, `comment` | `Segment.setCommentAtAddress` |
| `inline_comments` | `address`, `comment` | `Segment.setInlineCommentAtAddress` |
| `tags` | `address`, `tag` | `buildTag` + `addTagAtAddress` |
| `colors` | `address`, `color` | `setColorAtAddress` |
| `bookmarks` | `address`, `name` (optional) | `setBookmarkAtAddress` |

### Example payload

```json
{
  "labels": [{"address": "0x1000", "name": "entry_main"}],
  "comments": [{"address": "0x1000", "comment": "Recovered entry point"}],
  "inline_comments": [{"address": "0x1004", "comment": "Calls helper"}],
  "tags": [{"address": "0x1000", "tag": "review"}],
  "colors": [{"address": "0x1000", "color": "#FF112233"}],
  "bookmarks": [{"address": "0x1000", "name": "main entry"}]
}
```

## Behavior

- Opens a file picker when run from Hopper. Canceling leaves the document unchanged.
- Addresses accept unsigned integers or decimal or `0x` strings and must belong to a segment in the current document.
- Colors accept 32-bit unsigned integers or hexadecimal strings such as `#FF112233` and `0xFF112233`.
- Validates all records before writing. Unknown categories, invalid addresses and empty required text reject the batch. If Hopper rejects an operation during application, earlier changes may remain.
- Refreshes the Hopper view after applying annotations.
- Logs a summary of how many items were applied per category.

## Usage

### File picker

```
Scripts > Run Script > hopper_apply_annotations.py
```

### Programmatic

```python
from hopper_apply_annotations import apply_annotations

summary = apply_annotations(document, payload)
# summary = {"labels": 3, "comments": 5, ...}
```

## Dependencies

- Hopper’s built-in `Document` API. This script can run on its own.
