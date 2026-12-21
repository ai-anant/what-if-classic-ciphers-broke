#!/usr/bin/env python3
"""
Fold the inventory and the crt.sh measurement into a single readable report.

Input  : data/ca_inventory.json, data/ct_volume.json
Output : reports/summary.md

Nothing here computes new facts. Every number comes from the two JSON files, and every
count links back to its crt.sh evidence URL, so the report can be checked by hand.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path


def load(path: Path) -> dict:
    return json.loads(path.read_text()) if path.exists() else {}


def fmt(n: int | None) -> str:
    return "—" if n is None else f"{n:,}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--inventory", default="data/ca_inventory.json")
    ap.add_argument("--volume", default="data/ct_volume.json")
    ap.add_argument("--out", default="../reports/summary.md")
    args = ap.parse_args()

    inv = load(Path(args.inventory))
    vol = load(Path(args.volume))
    if not inv:
        raise SystemExit("no inventory: run ca_inventory.py first")

    cas = inv.get("cas", [])
    affected = [c for c in cas if c.get("affected")]
    measured = vol.get("cas", {})
    ok = {k: v for k, v in measured.items() if v.get("status") == "ok"}
    unresolved = {k: v for k, v in measured.items() if v.get("status") != "ok"}
    total_direct = sum(v.get("unexpired_total", 0) for v in ok.values())
    total_subtree = sum(v.get("unexpired_subtree") or v.get("unexpired_total", 0) for v in ok.values())
    total_expired = sum(v.get("expired_certs", 0) for v in ok.values())
    truncated = sum(1 for v in ok.values() if v.get("children_truncated"))
    failed_children = sum(v.get("children_failed", 0) for v in ok.values())
    carried = sum(1 for v in ok.values() if v.get("subtree_carried"))
    counts = inv.get("counts", {})

    lines = [
        "# First-snapshot summary",
        "",
        f"Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC} from "
        f"`{inv.get('source', '?')}` (bundle `{(inv.get('bundle_sha256') or '')[:16]}…`).",
        "",
        "## What curl trusts",
        "",
        f"- {fmt(counts.get('total_unique'))} unique CA certificates "
        f"({counts.get('roots', 0)} roots, {counts.get('intermediates', 0)} intermediates)",
        f"- RSA-2048 or smaller: **{fmt(counts.get('rsa_affected'))}**",
        f"- RSA key sizes: {counts.get('rsa_key_size_distribution')}",
        f"- EC certificates: {fmt(counts.get('ec'))}",
        "",
        "## What is still valid behind the RSA ≤2048 CAs",
        "",
        f"- CAs measured: **{len(ok)}/{len(affected)}**"
        + (f" (+{len(unresolved)} unresolved)" if unresolved else ""),
        f"- Subtree walk completed for **{sum(1 for v in ok.values() if 'children' in v)}/{len(ok)}** measured CAs"
        + (" — the rest still show direct-only counts, so the totals below are partial." if any('children' not in v for v in ok.values()) else ""),
        f"- Certificates signed *directly* by those CAs: **{total_direct:,}**",
        f"- Certificates signed by their child CAs (the issuing intermediates): "
        f"**{total_subtree - total_direct:,}**",
        f"- **Total unexpired certificates reachable through those roots (one level down): {total_subtree:,}**",
        f"- Expired certificates behind the same CAs (excluded): {total_expired:,}",
        (f"- {failed_children} child CA fetches failed during this pass; "
         + (f"{carried} CA(s) show their last complete pass instead of a partial one." if carried
            else "those subtrees are floors and are retried on the next run.")
         if failed_children else ""),
        "",
        "Roots do not issue end-entity certificates; they issue intermediates, and the",
        "intermediates issue the leaves. The `subtree` column is the number that matters:",
        "every leaf under a child CA is forgeable when the root key falls.",
        "" + (f"> {truncated} CA(s) had more children than `--max-children` allowed; their subtree is a lower bound." if truncated else ""),
        "",
        "| CA | key | crt.sh CA | child CAs | direct | subtree |",
        "|----|-----|-----------|----------:|-------:|--------:|",
    ]
    for sha, v in sorted(ok.items(), key=lambda kv: kv[1].get("unexpired_subtree") or kv[1].get("unexpired_total", 0), reverse=True):
        caid = v.get("caid")
        name = v.get("subject", "?").replace("|", "\\|")
        kids = v.get("children_found", len(v.get("children", [])))
        lines.append(
            f"| {name} | {v.get('key_algorithm')}-{v.get('key_bits')} | "
            f"[{caid}](https://crt.sh/?caid={caid}) | {kids} | {fmt(v.get('unexpired_certs'))} | "
            f"{fmt(v.get('unexpired_subtree') or v.get('unexpired_total'))} |"
        )

    pending = [c for c in affected if c["sha256"] not in measured]
    if pending:
        lines += ["", f"### Not yet measured ({len(pending)})", ""]
        lines += [f"- {c['subject']}" for c in pending]

    if unresolved:
        lines += ["", f"### Unresolved ({len(unresolved)})", ""]
        for v in unresolved.values():
            err = (v.get("error") or v.get("status") or "?").splitlines()[0][:120]
            lines.append(f"- {v.get('subject', '?')} — {err}")

    lines += [
        "",
        "Per-CA detail with evidence URLs: [ct_volume.md](ct_volume.md).",
        "Method and limits: [METHODOLOGY.md](../METHODOLOGY.md).",
        "",
    ]

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines))
    print(f"wrote {out}")
    print(f"measured {len(ok)}/{len(affected)} · direct {total_direct:,} · subtree {total_subtree:,}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
