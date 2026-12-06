#!/usr/bin/env python3
"""
DNSSEC key audit: what does the signed DNS hierarchy actually rest on?

The root zone's KSK is the trust anchor for every signed TLD. If RSA-2048 is
forgeable, whoever can sign with the root KSK can forge any signed zone — no CA
involved, no certificate to revoke. This measures the algorithm and key size of
the DNSKEYs at the root and at a sample of TLDs.

Usage:
    python audit_dnssec.py --out data/dnssec.json
    python audit_dnssec.py --zone . --zone com --zone in --json
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path

import dns.edns
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype

ALGS = {
    3: "DSA/SHA1", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1",
    8: "RSASHA256", 10: "RSASHA512", 12: "ECC-GOST", 13: "ECDSAP256SHA256",
    14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448",
}
DEFAULT_ZONES = [".", "com", "net", "org", "info", "biz", "io", "in", "uk", "de", "nl",
                 "fr", "eu", "se", "ch", "pl", "jp", "au", "ca", "br", "ru", "cn", "za"]
RESOLVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]


def rsa_bits(key: bytes) -> int:
    """Key wire format for RSA: one length byte, exponent, then modulus."""
    if not key:
        return 0
    explen = key[0]
    modulus = key[1 + explen:]
    while modulus[:1] == b"\x00":
        modulus = modulus[1:]
    return len(modulus) * 8


def query_dnskey(zone: str) -> list[dict]:
    name = dns.name.from_text(zone)
    q = dns.message.make_query(name, dns.rdatatype.DNSKEY, want_dnssec=True)
    q.use_edns(0, dns.flags.DO, 4096)
    last = None
    for server in RESOLVERS:
        try:
            resp = dns.query.udp(q, server, timeout=6)
            if resp.rcode() != 0:
                last = f"rcode {dns.rcode.to_text(resp.rcode())}"
                continue
            keys = []
            for rrset in resp.answer:
                if rrset.rdtype != dns.rdatatype.DNSKEY:
                    continue
                for rd in rrset:
                    flags, proto, alg = struct.unpack(">HBB", rd.to_wire()[:4])
                    key = rd.to_wire()[4:]
                    bits = rsa_bits(key) if alg in (5, 7, 8, 10) else (
                        {"13": 256, "14": 384, "15": 256, "16": 456}.get(str(alg), 0))
                    keys.append({
                        "flags": flags,
                        "role": "KSK" if flags & 1 else "ZSK",
                        "algorithm": ALGS.get(alg, f"alg{alg}"),
                        "algorithm_id": alg,
                        "bits": bits,
                        "key_tag": None,
                    })
            return keys
        except Exception as exc:  # noqa: BLE001
            last = type(exc).__name__
    raise RuntimeError(last or "no answer")


def verdict(keys: list[dict], threshold: int) -> tuple[str, str]:
    if not keys:
        return "medium", "no DNSKEY returned (zone may be unsigned or the resolver refused DO)"
    weak = [k for k in keys if k["algorithm_id"] in (5, 6, 7) ]
    if weak:
        return "critical", f"{len(weak)} key(s) signed with SHA-1 algorithms — deprecated"
    small = [k for k in keys if k["algorithm_id"] in (3, 5, 6, 7, 8, 10) and 0 < k["bits"] <= threshold]
    if small:
        return "high", f"{len(small)} RSA-{min(k['bits'] for k in small)} key(s): forgeable if RSA-2048 falls"
    return "ok", "strongest available algorithm in use"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--zone", action="append", default=[])
    ap.add_argument("--threshold", type=int, default=2048)
    ap.add_argument("--out", default="data/dnssec.json")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    zones = args.zone or DEFAULT_ZONES
    results = []
    for zone in zones:
        try:
            keys = query_dnskey(zone)
            sev, note = verdict(keys, args.threshold)
        except Exception as exc:  # noqa: BLE001
            keys, sev, note = [], "error", f"query failed: {exc}"
        results.append({"zone": zone or ".", "keys": keys, "severity": sev, "note": note})
        if not args.json:
            ks = ", ".join(f"{k['role']} {k['algorithm']}-{k['bits']}" for k in keys) or "—"
            print(f"{sev.upper():<8} {zone or '.':<8} {ks}")

    rsa = [r for r in results if any(k["algorithm_id"] in (5, 7, 8, 10) for k in r["keys"])]
    weak = [r for r in results if r["severity"] in ("critical", "high")]
    doc = {
        "schema": "dnssec-audit/v1",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "threshold_bits": args.threshold,
        "zones_total": len(results),
        "zones_with_rsa": len(rsa),
        "zones_affected": len(weak),
        "zones": results,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2) + "\n")
    if args.json:
        print(json.dumps(doc, indent=2))
    else:
        print(f"\n{len(weak)}/{len(results)} zones rest on RSA<= {args.threshold} or SHA-1 · wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
