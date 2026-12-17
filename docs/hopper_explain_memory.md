---
title: Explain This Memory
source_ref: master
---

**Version 2.0 preview** · [Download master (ZIP)](https://github.com/{{ site.repository }}/archive/refs/heads/master.zip) · [Stable {{ site.release }}](https://github.com/{{ site.repository }}/releases/tag/{{ site.release }})

Use the master checkout for this guide. The stable package contains the previous menu.

After background analysis, select an integer load or store. Choose **Scripts → Explain This Memory**. The report lists the base, byte displacement, width per register, and candidate values. **Show Layout…** includes a field name only when a matching dispatch body and field layout support it.

**Go to Store…** and **Find Reads…** include nearby matching displacements. Verify the base register and lifetime because these are possible aliases. **Explain Value…** visits supporting definitions. **More…** offers **Save Report…**, **Find Stores…** and **Why Unknown?**. Saving JSON or Markdown leaves the database unchanged.

```sh
python3 hopper_explain_memory.py examples/StateUniversal 0x100001314 --arch arm64e --out-json fields.json
```

The reader handles immediate-offset scalar and paired integer accesses. It bounds metadata searches to 24 indirect calls and 32,768 instructions. Unresolved loads, unsupported addressing modes or changing memory can leave the value unknown. [Try both layouts in StateUniversal](hopper_toolkit.md#stateuniversal).
