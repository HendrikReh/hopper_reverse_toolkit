"""Check repository Markdown links and headings without downloading remote content."""

import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

from markdown_it import MarkdownIt

ROOT = Path(__file__).resolve().parents[2]


def anchors(text: str) -> set[str]:
    headings = re.findall(r"^#+ (.+)$", text, re.MULTILINE)
    slugs = {re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings}
    return slugs | set(re.findall(r'<a (?:name|id)="([^"]+)"', text))


def check(source: Path, url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme or parts.netloc:
        return
    target = (source.parent / unquote(parts.path)).resolve() if parts.path else source
    if not target.is_relative_to(ROOT) or not target.exists():
        raise ValueError(f"{source.relative_to(ROOT)} links to missing {url}")
    fragment = unquote(parts.fragment)
    if fragment and target.is_file():
        text = target.read_text(encoding="utf-8")
        if re.fullmatch(r"L\d+", fragment):
            if 1 <= int(fragment[1:]) <= len(text.splitlines()):
                return
        elif fragment in anchors(text):
            return
        raise ValueError(f"{source.relative_to(ROOT)} links to missing anchor {url}")


def main() -> None:
    parser = MarkdownIt()
    sources = [
        ROOT / "README.md",
        ROOT / "SECURITY.md",
        ROOT / "CONTRIBUTING.md",
        ROOT / "tests/fixtures/compatibility/README.md",
        *sorted((ROOT / "docs").rglob("*.md")),
    ]
    for source in sources:
        raw = source.read_text(encoding="utf-8")
        for token in parser.parse(raw):
            for child in token.children or []:
                if child.type in ("link_open", "image"):
                    check(source, str(child.attrs["href" if child.type == "link_open" else "src"]))
        for url in re.findall(r'<(?:img|source|a)\s[^>]*?\b(?:src|srcset|href)="([^"]+)"', raw):
            check(source, url)
    print(f"Checked {len(sources)} Markdown files")


if __name__ == "__main__":
    main()
