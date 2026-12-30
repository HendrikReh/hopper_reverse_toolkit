"""Stage the versioned handbook from repository sources, without deploying it."""

import json
import re
import shutil
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

from markdown_it import MarkdownIt

import hopper_toolkit
from tools.engineering.docs import ROOT
from tools.engineering.docs import main as check_sources


def command(*args):
    return subprocess.check_output(
        [sys.executable, "-B", ROOT / "hrt", *args], cwd=ROOT, text=True, timeout=45
    )


def reference():
    yield "# Generated reference\n"
    yield "## Command line\n"
    for group in (
        "",
        "inspect",
        "explain",
        "workspace",
        "report",
        "graph",
        "mcp",
        "install",
        "doctor",
    ):
        yield f"### hrt {group}\n"
        yield "```text\n" + command(*group.split(), "--help") + "```\n"
    for path in sorted((ROOT / "schemas").glob("*.schema.json")):
        schema = json.loads(path.read_bytes())
        yield f"## {schema['title']}\n"
        yield "Required fields include " + ", ".join(schema["required"]) + ".\n"
        yield "```json\n" + json.dumps(schema, indent=2) + "\n```\n"


def example():
    line = "./hrt report show tests/fixtures/compatibility/decision.json"
    if line not in (ROOT / "docs/hrt.md").read_text().splitlines():
        raise ValueError("Missing portable example")
    report = json.loads(command(*line.split()[1:]))
    if report["coverage"] != "partial" or len(report["findings"]) != 2:
        raise ValueError("Unexpected archived decision")


class References(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.ids = set()

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if value and name in ("id", "name"):
                self.ids.add(value)
            if value and name in ("href", "src", "srcset"):
                self.links.append(value)


def audit(site):
    pages = {}
    for path in site.rglob("*.html"):
        page = References()
        page.feed(path.read_text())
        pages[path] = page
    if not pages or not (site / "reference.html").exists():
        raise ValueError("Missing rendered pages")
    failures = []
    for src, page in pages.items():
        for link in page.links:
            url = urlsplit(link)
            if url.scheme or url.netloc:
                continue
            target = (
                (
                    (site if url.path.startswith("/") else src.parent)
                    / unquote(url.path.lstrip("/"))
                ).resolve()
                if url.path
                else src
            )
            if target.is_dir():
                target = target / "index.html"
            if (
                not target.is_relative_to(site)
                or not target.is_file()
                or (
                    url.fragment
                    and target in pages
                    and unquote(url.fragment) not in pages[target].ids
                )
            ):
                failures.append(f"{src.relative_to(site)} -> {link}")
    if failures:
        raise ValueError("\n".join(failures[:15]))
    print(f"Checked {len(pages)} rendered pages in {site}")


def stage(dest):
    sources = [
        ROOT / f
        for f in (
            "README.md",
            "CONTRIBUTING.md",
            "CHANGELOG.md",
            "SECURITY.md",
            "tests/fixtures/compatibility/README.md",
        )
    ]
    for directory in ("docs", "examples", "prompt_pack"):
        sources.extend((ROOT / directory).rglob("*.md"))
    tracked = set(
        subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT, text=True).split("\0")
    )
    tracked.update(
        {
            "docs/engineering/phase-6-measurements.jsonl",
            "docs/engineering/phase-6-oracle.json",
            "docs/engineering/search-study.jsonl",
        }
    )
    for src in sources:
        out = dest / src.relative_to(ROOT)
        out.parent.mkdir(parents=True, exist_ok=True)
        raw = src.read_text()
        urls = re.findall(r'<(?:img|source|a)\s[^>]*?\b(?:src|srcset|href)="([^"]+)"', raw)
        for token in MarkdownIt().parse(raw):
            for child in token.children or []:
                if child.type in ("link_open", "image"):
                    urls.append(child.attrs["href" if child.type == "link_open" else "src"])
        for url in urls:
            link = urlsplit(url)
            if link.scheme or link.netloc or not link.path:
                continue
            path = (src.parent / unquote(link.path)).resolve()
            if path in sources:
                continue
            relative = path.relative_to(ROOT)
            if str(relative) not in tracked or str(relative).startswith("."):
                raise ValueError(f"Untracked or private asset {relative}")
            (dest / relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dest / relative)
        out.write_text(
            raw.replace(
                'href="docs/hopper_investigations.md"', 'href="docs/hopper_investigations.html"'
            )
        )
    (dest / "reference.md").write_text("\n".join(reference()))


def main():
    check_sources()
    example()
    version = hopper_toolkit.VERSION
    out = ROOT / "build/site" / version
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as temp:
        folder = Path(temp)
        stage(folder / "content")
        config = (ROOT / "tools/engineering/zensical.toml").read_text()
        (folder / "zensical.toml").write_text(config.replace("@VERSION@", version))
        subprocess.run(
            [Path(sys.executable).parent / "zensical", "build", "--clean", "--strict"],
            cwd=folder,
            check=True,
        )
        site = folder / "site"
        audit(site)
        if out.exists():
            out.rename(folder / "previous")
        site.rename(out)
    print(out)


if __name__ == "__main__":
    main()
