#!/usr/bin/env python3
"""
TLS fleet audit: how much of the web's leaf/chain material still includes RSA-2048?

Walks the served chain of the top N domains and records every link's key type and
size. One RSA-2048 certificate anywhere in the chain means that host is forgeable
under the hypothesis — a leaf signed by a forgeable intermediate is forgeable, and
an intermediate signed by a forgeable root is forgeable.

Usage:
    python audit_fleet.py --top 200 --out data/tls_fleet.json
    python audit_fleet.py --hosts-file hosts.txt --workers 8
"""

from __future__ import annotations

import argparse
import io
import json
import re
import sys
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "credential-audit"))
from audit_x509 import fetch_chain, key_facts, cn_of  # noqa: E402

TRANCO = "https://tranco-list.eu/top-1m.csv.zip"


def load_domains(top: int, cache: Path) -> list[str]:
    cache.parent.mkdir(parents=True, exist_ok=True)
    if not cache.exists():
        r = requests.get(TRANCO, timeout=120)
        r.raise_for_status()
        cache.write_bytes(r.content)
    with zipfile.ZipFile(io.BytesIO(cache.read_bytes())) as zf:
        name = zf.namelist()[0]
        text = zf.read(name).decode("utf-8", "replace")
    domains = []
    for line in text.splitlines()[:top]:
        parts = line.split(",")
        if len(parts) >= 2:
            domains.append(parts[1].strip())
    return domains


def probe(domain: str, threshold: int) -> dict:
    rec: dict = {"domain": domain, "status": "ok"}
    try:
        certs, proto, cipher = fetch_chain(domain, 443, timeout=20)
    except Exception as exc:  # noqa: BLE001
        rec.update(status="error", error=type(exc).__name__)
        return rec
    if not certs:
        rec.update(status="error", error="no certificate")
        return rec
    chain = []
    for depth, cert in enumerate(certs):
        alg, bits = key_facts(cert)
        role = "leaf" if depth == 0 else ("root" if cert.subject == cert.issuer else "intermediate")
        chain.append({"depth": depth, "role": role, "key": f"{alg}-{bits}",
                      "cn": cn_of(cert.subject), "not_after": cert.not_valid_after_utc.isoformat()[:10]})
    affected = [c for c in chain if c["key"].startswith("RSA-") and int(c["key"].split("-")[1]) <= threshold]
    rec.update(protocol=proto, chain=chain, affected=bool(affected),
               weak_links=[c["role"] for c in affected])
    return rec


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--top", type=int, default=200)
    ap.add_argument("--hosts-file")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--threshold", type=int, default=2048)
    ap.add_argument("--out", default="data/tls_fleet.json")
    ap.add_argument("--list-cache", default=".cache/tranco-top-1m.csv.zip")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    if args.hosts_file:
        domains = [l.strip() for l in Path(args.hosts_file).read_text().splitlines()
                   if l.strip() and not l.startswith("#")]
    else:
        domains = load_domains(args.top, Path(args.list_cache))

    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(probe, d, args.threshold): d for d in domains}
        for i, fut in enumerate(as_completed(futures), 1):
            rec = fut.result()
            results.append(rec)
            if not args.json and (i % 25 == 0 or i == len(domains)):
                done = [r for r in results if r["status"] == "ok"]
                bad = sum(1 for r in done if r.get("affected"))
                print(f"  {i}/{len(domains)} probed · {bad}/{len(done)} with RSA<={args.threshold} in chain")

    ok = [r for r in results if r["status"] == "ok"]
    affected = [r for r in ok if r.get("affected")]
    leaf_only = [r for r in affected if r.get("weak_links") == ["leaf"]]
    via_inter = [r for r in affected if "intermediate" in (r.get("weak_links") or [])]
    via_root = [r for r in affected if "root" in (r.get("weak_links") or [])]
    protos = Counter(r.get("protocol", "?") for r in ok)

    doc = {
        "schema": "tls-fleet/v1",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "threshold_bits": args.threshold,
        "domains_requested": len(domains),
        "domains_probed": len(ok),
        "domains_failed": len(domains) - len(ok),
        "domains_affected": len(affected),
        "affected_pct": round(100 * len(affected) / len(ok), 1) if ok else 0,
        "weak_leaf_only": len(leaf_only),
        "weak_via_intermediate": len(via_inter),
        "weak_via_root": len(via_root),
        "protocols": dict(protos),
        "results": results,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2) + "\n")
    if args.json:
        print(json.dumps({k: v for k, v in doc.items() if k != "results"}, indent=2))
    else:
        print(f"\n{len(affected)}/{len(ok)} reachable hosts ({doc['affected_pct']}%) have RSA<={args.threshold} in the chain")
        print(f"  leaf only: {len(leaf_only)} · via intermediate: {len(via_inter)} · via root: {len(via_root)}")
        print(f"  protocols: {dict(protos)}")
        print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
