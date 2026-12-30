"""An offline, self-contained view over a bounded collection of Hopper reports."""

_STYLE = """
:root{color-scheme:light;--ink:#172a38;--accent:#006956;--line:#cbd6d6}
*{box-sizing:border-box}
body{margin:0;color:var(--ink);background:#f4f6f7;font:16px/1.5 system-ui,sans-serif}
main{width:min(1024px,94%);margin:38px auto}
h1,h2,p{margin:0}
header{border-top:5px solid var(--accent);padding:24px 0}
h1{font-size:clamp(26px,4vw,36px);letter-spacing:-.04em}
header p,small{color:#48616b}
b,small{font-size:.84rem;letter-spacing:.045em}
b{color:var(--accent);text-transform:uppercase}
form,.meta{display:flex;align-items:center;gap:14px;flex-wrap:wrap}
form{padding-bottom:10px}
input[type=search]{font:inherit;border:1px solid #728891;border-radius:6px;padding:8px 12px;width:min(360px,100%)}
output{margin-left:auto;font-variant-numeric:tabular-nums}
article{margin:16px 0;padding:24px;background:white;border:1px solid var(--line);border-radius:10px;overflow-wrap:anywhere}
h2{font-size:1.28rem;margin:10px 0}
code,td{font:14px/1.6 ui-monospace,Menlo,monospace}
.meta code{color:var(--accent);font-weight:bold}
ul{list-style:none;padding:0}
li{border-left:3px solid #85bcb3;padding:6px 12px;background:#f0f8f6;margin:4px 0}
aside{background:#fff5da;padding:12px 16px;margin:12px 0}
summary{cursor:pointer;color:var(--accent);font-weight:600;padding:8px 0}
details{border-top:1px solid var(--line);margin-top:16px}
table{width:100%;text-align:left;border-collapse:collapse;table-layout:fixed}
th,td{vertical-align:top;padding:6px;border-bottom:1px solid var(--line)}
th{font-size:13px}
th:nth-child(-n+2){width:22%}
@media(max-width:600px){article{padding:14px}.meta{gap:7px}td{font-size:12px}th:nth-child(-n+2){width:28%}main{margin:12px auto}}
@media print{body{background:white}form{display:none}article{break-inside:avoid}main{width:100%;margin:0}}
"""
_SCRIPT = """
const form = document.querySelector("form");
const cards = [...document.querySelectorAll("article")];
function filter() {
  const q = document.getElementById("search").value.trim().toLowerCase();
  const only = document.getElementById("open").checked;
  let count = 0;
  for (const card of cards) {
    card.hidden = (only && !card.querySelector("aside")) || !card.textContent.toLowerCase().includes(q);
    if (!card.hidden) count++;
  }
  document.querySelector("output").textContent = count + " of " + cards.length + " reports";
}
form.addEventListener("input", filter);
form.addEventListener("submit", event => event.preventDefault());
filter();
"""


def card(row, steps, index):
    from pathlib import Path

    def safe(text):
        # Hopper ships a reduced standard library. Only emit escaped text nodes.
        return (
            str(text)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#x27;")
        )

    parts = [
        f'<article id="report-{index}"><div class="meta"><b>{safe(row["kind"])}</b><code>{safe(row["site"])}</code><small>{safe(row["arch"])} · {safe(Path(row["file"]).name)}</small></div>',
        f"<h2>{safe(row['title'])}</h2>",
    ]
    if "coverage" in row:
        parts.append(f"<p>Coverage · {safe(row['coverage'])} · Binary reproduction unchecked</p>")
    if row["observations"]:
        parts.append(
            "<ul>"
            + "".join(f"<li><code>{safe(item)}</code></li>" for item in row["observations"])
            + "</ul>"
        )
    if row["unresolved"]:
        parts.append(
            "<aside><strong>Unresolved</strong>"
            + "".join(f"<p>{safe(item)}</p>" for item in row["unresolved"])
            + "</aside>"
        )
    parts.append(
        f"<details><summary>Evidence · {len(steps)} steps</summary><p>Slice SHA-256 <code>{safe(row['sha256'])}</code></p>"
    )
    if steps:
        parts.append(
            "<table><thead><tr><th>Address</th><th>Bytes</th><th>Instruction</th></tr></thead><tbody>"
        )
        parts.extend(
            "<tr>" + "".join(f"<td>{safe(v)}</td>" for v in step) + "</tr>" for step in steps
        )
        parts.append("</tbody></table>")
    return "".join(parts) + "</details></article>"


def render_page(cards, generation=None):
    context = ""
    if generation is not None:
        if len(generation) != 64 or any(c not in "0123456789abcdef" for c in generation):
            raise ValueError("Invalid generation")
        context = f'<p>Generation <code>{generation}</code> · Disclosure <code>html-default-v1</code></p>'
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Investigation review · Hopper Reverse Toolkit</title><style>{_STYLE}</style></head>
<body><main><header><b>Hopper Reverse Toolkit</b><h1>Investigation review</h1>
<p>Saved static observations. Expand evidence to inspect instruction bytes and slice identity.</p>{context}</header>
<form><label for="search">Filter</label><input id="search" type="search" placeholder="Address, result or instruction">
<label><input id="open" type="checkbox"> Unresolved only</label><output aria-live="polite">{len(cards)} reports</output></form>
{"".join(cards)}</main><script>{_SCRIPT}</script></body></html>"""
