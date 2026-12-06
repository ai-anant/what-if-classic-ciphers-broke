#!/usr/bin/env python3
"""
Style gate: fail on the constructions the writing guide forbids.

Runs on the repository's markdown and on the generated HTML. Code blocks, inline code,
URLs and identifiers are stripped first, because `summarize.py` and `authorized_keys`
are names, not prose.

Usage:
    python site/style.py                 # the site build output plus the docs
    python site/style.py README.md ...   # specific files
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

RULES = [
    ("em dash", re.compile(r"[—–]"), "restructure the sentence; do not use a dash for emphasis"),
    ("manufactured contrast", re.compile(r"\bnot just (a|an|the|about)\b", re.I),
     "'not just X' is the banned construction; state the claim directly"),
    ("manufactured contrast", re.compile(r"\bIt is not .{0,40}\. It is\b"), "state the claim once"),
    ("manufactured contrast", re.compile(r"\bisn'?t about\b", re.I), "state the claim once"),
    ("ai phrase", re.compile(r"\bload[- ]bearing\b", re.I), "drop the metaphor"),
    ("ai phrase", re.compile(r"\blet that sink in\b", re.I), "delete"),
    ("ai phrase", re.compile(r"\bhere is where things get interesting\b", re.I), "delete"),
    ("ai opener", re.compile(r"\bin today'?s (rapidly )?(evolving|changing)\b", re.I), "delete"),
    ("american spelling", re.compile(r"\borganiz(e|ed|ing|ation)\b", re.I), "organis-"),
    ("american spelling", re.compile(r"\bbehavior\b", re.I), "behaviour"),
    ("american spelling", re.compile(r"\bprioritiz(e|ed|ing)\b", re.I), "prioritis-"),
    ("american spelling", re.compile(r"\banalyz(e|ed|ing)\b", re.I), "analys-"),
    ("american spelling", re.compile(r"\boptimiz(e|ed|ing)\b", re.I), "optimis-"),
    ("american spelling", re.compile(r"\brecogniz(e|ed|ing)\b", re.I), "recognis-"),
    ("american spelling", re.compile(r"\bsummariz(e|ed|ing)\b", re.I), "summaris-"),
    ("american spelling", re.compile(r"\bcentraliz(e|ed|ing)\b", re.I), "centralis-"),
    ("american spelling", re.compile(r"\bcustomiz(e|ed|ing)\b", re.I), "customis-"),
    ("american spelling", re.compile(r"\bmodeling\b", re.I), "modelling"),
    ("american spelling", re.compile(r"\bsignaling\b", re.I), "signalling"),
    ("american spelling", re.compile(r"\bcolor(s|ed)?\b", re.I), "colour"),
]

CODE_BLOCK = re.compile(r"```.*?```", re.S)
INLINE_CODE = re.compile(r"`[^`]*`")
URL = re.compile(r"https?://\S+")
HTML_TAG = re.compile(r"<[^>]+>")
QUOTED = re.compile(r"“[^”]*”|«[^»]*»")


def strip(text: str, is_html: bool) -> str:
    text = CODE_BLOCK.sub(" ", text)
    text = INLINE_CODE.sub(" ", text)
    text = URL.sub(" ", text)
    if is_html:
        text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", text, flags=re.S | re.I)
        text = HTML_TAG.sub(" ", text)
    return text


def check(path: Path) -> list[str]:
    try:
        raw = path.read_text(errors="replace")
    except OSError:
        return []
    prose = strip(raw, path.suffix in (".html", ".htm"))
    # Spelling rules do not apply inside quotations: someone else's words keep their spelling.
    unquoted_lines = QUOTED.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), prose).splitlines()
    problems = []
    for lineno, line in enumerate(prose.splitlines(), 1):
        for label, pattern, advice in RULES:
            haystack = unquoted_lines[lineno - 1] if label == "american spelling" and lineno <= len(unquoted_lines) else line
            for m in pattern.finditer(haystack):
                snippet = line.strip()
                if len(snippet) > 110:
                    start = max(0, m.start() - 40)
                    snippet = ("…" if start else "") + line[start:m.end() + 40].strip() + "…"
                problems.append(f"{path}:{lineno}: {label}: {m.group(0)!r} ({advice}) … {snippet}")
    return problems


def main(argv: list[str]) -> int:
    if len(argv) > 1:
        files = [Path(a) for a in argv[1:]]
    else:
        root = Path(__file__).resolve().parent.parent
        files = sorted(
            list(root.glob("*.md"))
            + list((root / "surface").glob("*.md"))
            + list((root / "ca-analysis").glob("*.md"))
            + list((root / "credential-audit").glob("*.md"))
            + list((root / "site" / "dist").glob("*.html"))
        )
    problems: list[str] = []
    for f in files:
        problems.extend(check(f))
    if problems:
        print(f"{len(problems)} style problem(s):")
        for p in problems:
            print("  " + p)
        return 1
    print(f"style: clean ({len(files)} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
