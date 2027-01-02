#!/usr/bin/env python3
"""Check the relative links, anchors and images of the versioned Markdown files. Standard library only, no network access.

    python scripts/check_docs_links.py

Exit code 1 if a target does not exist.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
LINK = re.compile(r"!?\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)|(?:href|src)=\"([^\"]+)\"")
FENCE = re.compile(r"^(```|~~~).*?^\1\s*$", re.MULTILINE | re.DOTALL)


def slug(title: str) -> str:
    """Anchor that GitHub gives to a heading."""
    title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", re.sub(r"<[^>]+>|[*`]", "", title)).strip().lower()
    return re.sub(r"[^\w\- ]", "", title).replace(" ", "-")


def anchors(path: Path) -> set[str]:
    text = FENCE.sub("", path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for title in re.findall(r"^#{1,6}\s+(.+?)\s*#*$", text, re.MULTILINE):
        base = name = slug(title)
        n = 0
        while name in found:
            n += 1
            name = f"{base}-{n}"
        found.add(name)
    return found | set(re.findall(r"(?:id|name)=\"([^\"]+)\"", text))


def main() -> int:
    files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "*.md"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split("\n")
    errors, links = [], 0
    for name in filter(None, files):
        source = ROOT / name
        if not source.exists():
            continue
        text = re.sub(r"`[^`\n]*`", "", FENCE.sub("", source.read_text(encoding="utf-8")))
        for target in (a or b for a, b in LINK.findall(text)):
            if re.match(r"[a-z][a-z0-9+.-]*:", target, re.IGNORECASE):
                continue
            links += 1
            file, _, anchor = unquote(target).partition("#")
            path = (source.parent / file).resolve() if file else source
            if not path.exists():
                errors.append(f"{name}: {target} does not exist")
            elif anchor and path.suffix == ".md" and anchor not in anchors(path):
                errors.append(f"{name}: no heading for {target}")
    print(f"{links} relative links checked, {len(errors)} broken")
    print("\n".join(errors))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
