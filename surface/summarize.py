#!/usr/bin/env python3
"""Fold the surface measurements into reports/surface.md."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


def load(p: Path) -> dict:
    return json.loads(p.read_text()) if p.exists() else {}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data")
    ap.add_argument("--out", default="../reports/surface.md")
    args = ap.parse_args()
    d = Path(args.data)

    dns = load(d / "dnssec.json")
    dkim = load(d / "dkim.json")
    oidc = load(d / "oidc.json")
    tls = load(d / "tls_fleet.json")

    L = ["# RSA-2048 dependency surface — measured rows", "",
         f"Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}. "
         "Map and reasoning: [surface/SURFACE.md](../surface/SURFACE.md).", ""]

    if tls:
        L += ["## TLS fleet", "",
              f"- domains requested: {tls.get('domains_requested')}, reachable: {tls.get('domains_probed')}, "
              f"failed: {tls.get('domains_failed')}",
              f"- **{tls.get('domains_affected')} ({tls.get('affected_pct')}%) serve a chain containing RSA≤2048**",
              f"- leaf only: {tls.get('weak_leaf_only')} · via intermediate: {tls.get('weak_via_intermediate')} · "
              f"via root: {tls.get('weak_via_root')}",
              f"- protocols: {tls.get('protocols')}"]
        worst = [r for r in tls.get("results", []) if r.get("affected")][:15]
        if worst:
            L += ["", "| domain | weak links | chain |", "|--------|-----------|-------|"]
            for r in worst:
                chain = " → ".join(f"{c['key']}" for c in r.get("chain", []))
                L.append(f"| {r['domain']} | {', '.join(r.get('weak_links', []))} | {chain} |")
        L.append("")

    if dns:
        L += ["## DNSSEC", "",
              f"- zones measured: {dns.get('zones_total')}, signed with RSA: {dns.get('zones_with_rsa')}, "
              f"**affected (RSA≤2048 or SHA-1): {dns.get('zones_affected')}**", "",
              "| zone | keys | severity |", "|------|------|----------|"]
        for z in dns.get("zones", []):
            keys = ", ".join(f"{k['role']} {k['algorithm']}-{k['bits']}" for k in z["keys"]) or "—"
            L.append(f"| {z['zone']} | {keys} | {z['severity']} |")
        L.append("")

    if dkim:
        L += ["## DKIM", "",
              f"- domains probed: {dkim.get('domains_probed')}, publishing DKIM: {dkim.get('domains_with_dkim')}, "
              f"records found: {dkim.get('records')}",
              f"- RSA key sizes: {dkim.get('rsa_key_size_distribution')}",
              f"- **records at RSA≤1024 or ≤2048: {dkim.get('affected')}**", "",
              "| domain | selector | key |", "|--------|----------|-----|"]
        for r in sorted(dkim.get("findings", []), key=lambda x: (x["domain"], x["selector"])):
            L.append(f"| {r['domain']} | {r['selector']} | {r.get('kty', '?')}-{r.get('bits', 0)} |")
        L.append("")

    if oidc:
        L += ["## OIDC / JWT issuers", "",
              f"- issuers probed: {oidc.get('issuers_probed')}, readable: {oidc.get('issuers_readable')}",
              f"- **signing with RSA≤2048: {oidc.get('issuers_with_rsa2048')}**", "",
              "| issuer | keys | severity |", "|--------|------|----------|"]
        for r in oidc.get("results", []):
            keys = ", ".join(f"{k['kty']}-{k['bits']}" for k in r["keys"][:5]) or "—"
            L.append(f"| {r['name']} | {keys} | {r['severity']} |")
        L.append("")

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(L) + "\n")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
