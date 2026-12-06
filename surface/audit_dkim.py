#!/usr/bin/env python3
"""
DKIM key audit: what protects the signature on your outbound email?

DKIM signs mail with a per-domain RSA key published in DNS. A 2048-bit DKIM key is
exactly as forgeable as a 2048-bit CA key under the hypothesis — and unlike a
certificate, there is no revocation story and no browser to refuse the message.
Mail providers that validate DKIM (Gmail, Outlook, DMARC policy) will accept
anything signed with the forged key.

Selectors are not discoverable from DNS, so this probes a list of common ones.

Usage:
    python audit_dkim.py --domain gmail.com --domain outlook.com --json
    python audit_dkim.py --domains-file domains.txt --out data/dkim.json
"""

from __future__ import annotations

import argparse
import base64
import json
from datetime import datetime, timezone
from pathlib import Path

import dns.resolver
from cryptography.hazmat.primitives import serialization

SELECTORS = ["default", "google", "selector1", "selector2", "s1", "s2", "k1", "k2",
             "mail", "dkim", "smtp", "mta", "pm", "mx", "protonmail", "2023", "2024", "2025"]
DEFAULT_DOMAINS = ["gmail.com", "google.com", "outlook.com", "microsoft.com", "yahoo.com",
                   "protonmail.com", "proton.me", "icloud.com", "aol.com", "zoho.com",
                   "fastmail.com", "hey.com", "gmx.com", "yandex.com", "qq.com",
                   "amazon.com", "paypal.com", "github.com", "gitlab.com", "stripe.com"]


def parse_record(txt: str) -> dict:
    out: dict = {"raw_tags": {}}
    for part in txt.replace(" ", "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out["raw_tags"][k.lower()] = v
    p = out["raw_tags"].get("p", "")
    if not p:
        out["revoked"] = True
        return out
    try:
        der = base64.b64decode(p + "=" * (-len(p) % 4))
        pub = serialization.load_der_public_key(der)
        out["kty"] = type(pub).__name__.replace("PublicKey", "")
        out["bits"] = getattr(pub, "key_size", 0)
    except Exception as exc:  # noqa: BLE001
        out["error"] = f"unparseable key: {exc}"
    out["flags_test_mode"] = out["raw_tags"].get("t") == "y"
    out["hashing"] = out["raw_tags"].get("h", "sha256")
    out["key_type"] = out["raw_tags"].get("k", "rsa")
    return out


def probe(domain: str) -> list[dict]:
    found = []
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4
    resolver.timeout = 4
    for sel in SELECTORS:
        qname = f"{sel}._domainkey.{domain}"
        try:
            answers = resolver.resolve(qname, "TXT")
        except Exception:  # noqa: BLE001
            continue
        for rr in answers:
            txt = b"".join(rr.strings).decode("utf-8", "replace") if hasattr(rr, "strings") else str(rr)
            rec = {"domain": domain, "selector": sel, **parse_record(txt)}
            if rec.get("revoked"):
                continue  # p= empty: key withdrawn, nothing to attack
            found.append(rec)
    return found


def severity(rec: dict) -> str:
    if rec.get("revoked"):
        return "info"
    if rec.get("error"):
        return "medium"
    bits = rec.get("bits", 0)
    if rec.get("key_type") == "rsa":
        if bits and bits <= 1024:
            return "critical"
        if bits and bits <= 2048:
            return "high"
    if str(rec.get("hashing", "")).lower() in ("sha1", "1"):
        return "high"
    return "ok"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--domain", action="append", default=[])
    ap.add_argument("--domains-file")
    ap.add_argument("--out", default="data/dkim.json")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    domains = list(args.domain)
    if args.domains_file:
        domains += [l.strip() for l in Path(args.domains_file).read_text().splitlines()
                    if l.strip() and not l.startswith("#")]
    domains = domains or DEFAULT_DOMAINS

    records = []
    for d in domains:
        recs = probe(d)
        for r in recs:
            r["severity"] = severity(r)
        records.extend(recs)
        if not args.json:
            if recs:
                desc = ", ".join(f"{r['selector']}:{r.get('kty','?')}-{r.get('bits',0)}" for r in recs)
                print(f"{d:<24} {desc}")
            else:
                print(f"{d:<24} no DKIM selector found in the probe list")

    rsa = [r for r in records if r.get("kty") == "RSA"]
    dist: dict[str, int] = {}
    for r in rsa:
        dist[str(r.get("bits", 0))] = dist.get(str(r.get("bits", 0)), 0) + 1
    doc = {
        "schema": "dkim-audit/v1",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "domains_probed": len(domains),
        "domains_with_dkim": len({r["domain"] for r in records}),
        "records": len(records),
        "rsa_key_size_distribution": dict(sorted(dist.items(), key=lambda kv: int(kv[0]))),
        "affected": sum(1 for r in records if r["severity"] in ("critical", "high")),
        "findings": records,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2) + "\n")
    if args.json:
        print(json.dumps(doc, indent=2))
    else:
        print(f"\n{doc['domains_with_dkim']}/{len(domains)} domains publish DKIM · RSA sizes {doc['rsa_key_size_distribution']}")
        print(f"affected (RSA<=1024 or <=2048): {doc['affected']}/{doc['records']} · wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
