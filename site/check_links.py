#!/usr/bin/env python3
"""Fail if the built site has an internal link that does not resolve to a file."""

from __future__ import annotations

import re
import sys
from pathlib import Path


def main() -> int:
    d = Path(sys.argv[1] if len(sys.argv) > 1 else "site/dist")
    if not d.is_dir():
        print(f"no build directory at {d}", file=sys.stderr)
        return 2
    names = {p.name for p in d.iterdir()}
    ids: dict[str, set[str]] = {}
    for p in d.glob("*.html"):
        ids[p.name] = set(re.findall(r'id="([^"]+)"', p.read_text()))
    broken = []
    for p in sorted(d.glob("*.html")):
        for attr in re.findall(r'(?:href|src)="([^"]+)"', p.read_text()):
            if attr.startswith(("http://", "https://", "mailto:")):
                continue
            if attr.startswith("#"):
                if attr[1:] and attr[1:] not in ids[p.name]:
                    broken.append(f"{p.name}: missing anchor {attr}")
                continue
            target, _, anchor = attr.partition("#")
            target = target.split("?")[0]
            if target and target not in names:
                broken.append(f"{p.name}: missing file {target}")
            elif anchor and target.endswith(".html") and anchor not in ids.get(target, set()):
                broken.append(f"{p.name}: missing anchor {attr}")
    pages = len(list(d.glob("*.html")))
    if broken:
        print("broken internal links:")
        for b in broken:
            print("  " + b)
        return 1
    print(f"ok: {pages} pages, no broken internal links")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
