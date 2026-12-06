#!/usr/bin/env python3
"""
Inventory every CA in a trust bundle and flag the ones that die if RSA-2048 falls.

The output is the input to ct_volume.py, which measures how many unexpired
certificates each affected CA has actually issued.

Usage:
    python ca_inventory.py                                  # local /etc/ssl/certs/ca-certificates.crt
    python ca_inventory.py --source curl                    # https://curl.se/ca/cacert.pem
    python ca_inventory.py --bundle ./my-bundle.pem --threshold 2048
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

CURL_BUNDLE_URL = "https://curl.se/ca/cacert.pem"
LOCAL_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"

# Short attribute names, crt.sh style.
ABBR = {
    NameOID.COUNTRY_NAME: "C",
    NameOID.STATE_OR_PROVINCE_NAME: "ST",
    NameOID.LOCALITY_NAME: "L",
    NameOID.ORGANIZATION_NAME: "O",
    NameOID.ORGANIZATIONAL_UNIT_NAME: "OU",
    NameOID.COMMON_NAME: "CN",
    NameOID.EMAIL_ADDRESS: "emailAddress",
    NameOID.SERIAL_NUMBER: "serialNumber",
    NameOID.BUSINESS_CATEGORY: "businessCategory",
}
OID_JURIS_C = x509.ObjectIdentifier("1.3.6.1.4.1.311.60.2.1.3")
OID_JURIS_ST = x509.ObjectIdentifier("1.3.6.1.4.1.311.60.2.1.2")
OID_JURIS_L = x509.ObjectIdentifier("1.3.6.1.4.1.311.60.2.1.1")
ABBR.update({OID_JURIS_C: "jurisdictionC", OID_JURIS_ST: "jurisdictionST", OID_JURIS_L: "jurisdictionL"})


def dn_crtsh(name: x509.Name) -> str:
    """Render a DN the way crt.sh prints it: most-significant attribute first."""
    parts = []
    for rdn in name.rdns:
        for attr in rdn:
            label = ABBR.get(attr.oid, attr.oid.dotted_string)
            parts.append(f"{label}={attr.value}")
    return ", ".join(parts)


def dn_dict(name: x509.Name) -> dict[str, str]:
    out: dict[str, str] = {}
    for rdn in name.rdns:
        for attr in rdn:
            label = ABBR.get(attr.oid, attr.oid.dotted_string)
            out[label] = str(attr.value)
    return out


def key_facts(cert: x509.Certificate) -> tuple[str, int]:
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"EC ({pub.curve.name})", pub.curve.key_size
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(pub, (ed448.Ed448PublicKey,)):
        return "Ed448", 456
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size
    return type(pub).__name__, 0


def sig_facts(cert: x509.Certificate) -> dict[str, str]:
    try:
        h = cert.signature_hash_algorithm
        hash_name = h.name if h else "none"
    except (ValueError, TypeError):
        hash_name = "unknown"
    oid = cert.signature_algorithm_oid
    return {"signature_hash": hash_name, "signature_oid": oid.dotted_string, "signature_name": oid._name}


def load_bundle(source: str, bundle: str | None) -> tuple[bytes, str]:
    if bundle:
        data = Path(bundle).read_bytes()
        return data, f"file:{Path(bundle).resolve()}"
    if source == "curl":
        resp = requests.get(CURL_BUNDLE_URL, timeout=60, headers={"User-Agent": "what-if-classic-ciphers-broke/1.0"})
        resp.raise_for_status()
        return resp.content, CURL_BUNDLE_URL
    data = Path(LOCAL_BUNDLE).read_bytes()
    return data, f"file:{LOCAL_BUNDLE}"


def split_pem(data: bytes) -> list[bytes]:
    marker = b"-----BEGIN CERTIFICATE-----"
    blocks, idx = [], data.find(marker)
    while idx != -1:
        end = data.find(b"-----END CERTIFICATE-----", idx)
        if end == -1:
            break
        blocks.append(data[idx:end + len(b"-----END CERTIFICATE-----")])
        idx = data.find(marker, end)
    return blocks


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bundle", help="path to a PEM bundle (overrides --source)")
    ap.add_argument("--source", choices=["curl", "local"], default="local",
                    help="curl = fetch https://curl.se/ca/cacert.pem (what curl ships); local = OS trust store")
    ap.add_argument("--threshold", type=int, default=2048, help="flag RSA keys at or below this size (default 2048)")
    ap.add_argument("-o", "--out", default="data/ca_inventory.json")
    ap.add_argument("--md", default=None, help="also write a markdown table here")
    args = ap.parse_args()

    data, source = load_bundle(args.source, args.bundle)
    blocks = split_pem(data)
    if not blocks:
        print("no certificates found in bundle", file=sys.stderr)
        return 2

    cas = []
    for block in blocks:
        cert = x509.load_pem_x509_certificate(block)
        alg, bits = key_facts(cert)
        subj = dn_crtsh(cert.subject)
        iss = dn_crtsh(cert.issuer)
        self_signed = cert.subject == cert.issuer
        san: list[str] = []
        try:
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            san = [str(v) for v in ext.value.get_values_for_type(x509.DNSName)]
        except x509.ExtensionNotFound:
            pass
        cas.append({
            "subject": subj,
            "subject_attrs": dn_dict(cert.subject),
            "common_name": cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
            if cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME) else "",
            "issuer": iss,
            "self_signed": self_signed,
            "role": "root" if self_signed else "intermediate",
            "key_algorithm": alg,
            "key_bits": bits,
            "affected": alg == "RSA" and 0 < bits <= args.threshold,
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "expired": cert.not_valid_after_utc < datetime.now(timezone.utc),
            "sha256": cert.fingerprint(hashes.SHA256()).hex(),
            "serial": format(cert.serial_number, "x"),
            "san": san,
            **sig_facts(cert),
        })

    # A bundle can contain the same CA twice (e.g. two cross-signed copies).
    seen: dict[str, dict] = {}
    for ca in cas:
        seen.setdefault(ca["sha256"], ca)
    unique = list(seen.values())

    affected = [c for c in unique if c["affected"]]
    rsa_bits: dict[str, int] = {}
    for c in unique:
        if c["key_algorithm"] == "RSA":
            rsa_bits[str(c["key_bits"])] = rsa_bits.get(str(c["key_bits"]), 0) + 1

    doc = {
        "schema": "ca-inventory/v1",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": source,
        "bundle_sha256": hashlib.sha256(data).hexdigest(),
        "threshold_bits": args.threshold,
        "counts": {
            "total_unique": len(unique),
            "roots": sum(1 for c in unique if c["role"] == "root"),
            "intermediates": sum(1 for c in unique if c["role"] == "intermediate"),
            "rsa_affected": len(affected),
            "ec": sum(1 for c in unique if c["key_algorithm"].startswith("EC")),
            "rsa_key_size_distribution": dict(sorted(rsa_bits.items(), key=lambda kv: int(kv[0]))),
        },
        "cas": sorted(unique, key=lambda c: (not c["affected"], c["subject"])),
    }

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2) + "\n")

    print(f"source          : {source}")
    print(f"bundle sha256   : {doc['bundle_sha256'][:16]}…")
    print(f"unique CA certs : {len(unique)}  (roots={doc['counts']['roots']}, intermediates={doc['counts']['intermediates']})")
    print(f"RSA key sizes   : {doc['counts']['rsa_key_size_distribution']}")
    print(f"affected (RSA<={args.threshold}): {len(affected)}")
    for c in affected:
        print(f"  - {c['role']:12} {c['key_algorithm']}-{c['key_bits']:<5} {c['subject']}")

    if args.md:
        md = Path(args.md)
        md.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            "| # | role | key | not after | subject |",
            "|---|------|-----|-----------|---------|",
        ]
        for i, c in enumerate(affected, 1):
            lines.append(f"| {i} | {c['role']} | {c['key_algorithm']}-{c['key_bits']} | {c['not_after'][:10]} | {c['subject']} |")
        md.write_text("\n".join(lines) + "\n")
        print(f"markdown        : {md}")
    print(f"wrote           : {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
