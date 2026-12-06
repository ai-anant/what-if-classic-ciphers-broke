#!/usr/bin/env python3
"""
Audit the TLS certificate chain of live endpoints and flag every link that is
RSA <= 2048. One broken link is enough: a leaf signed by a forgeable intermediate
is forgeable, and an intermediate signed by a forgeable root is forgeable.

Usage:
    python audit_x509.py --host example.com --host api.example.com:8443
    python audit_x509.py --hosts-file hosts.txt --json
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import exit_code, finding, print_report, worst  # noqa: E402

PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


def fetch_chain(host: str, port: int, timeout: int = 25) -> tuple[list[x509.Certificate], str, str]:
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-showcerts"]
    # SNI only makes sense for names, not raw IPs.
    if not re.fullmatch(r"[0-9.]+", host):
        cmd += ["-servername", host]
    proc = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
    out = proc.stdout
    certs = [x509.load_pem_x509_certificate(b) for b in PEM_RE.findall(out)]
    proto = ""
    cipher = ""
    m = re.search(rb"Protocol\s*:\s*(\S+)", out)
    if m:
        proto = m.group(1).decode()
    m = re.search(rb"New, (\S+), Cipher is (\S+)", out)
    if m:
        proto = proto or m.group(1).decode()
        cipher = m.group(2).decode()
    return certs, proto, cipher


def key_facts(cert: x509.Certificate) -> tuple[str, int]:
    pub = cert.public_key()
    if hasattr(pub, "key_size"):
        name = type(pub).__name__.replace("PublicKey", "")
        curves = {"EllipticCurve": "EC", "RSAPublicKey": "RSA", "DSAPublicKey": "DSA"}
        return curves.get(name, name), pub.key_size
    return type(pub).__name__, 0


def cn_of(name: x509.Name) -> str:
    vals = name.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    return vals[0].value if vals else name.rfc4514_string()[:60]


def audit_host(host: str, port: int, threshold: int) -> tuple[list[dict], dict]:
    findings: list[dict] = []
    target = f"{host}:{port}"
    try:
        certs, proto, cipher = fetch_chain(host, port)
    except subprocess.TimeoutExpired:
        return [finding("connect", "critical", f"{target}: connection timed out")], {"target": target}
    except Exception as exc:  # noqa: BLE001
        return [finding("connect", "critical", f"{target}: {exc}")], {"target": target}

    if not certs:
        return [finding("connect", "critical", f"{target}: no certificate returned")], {"target": target}

    chain = []
    now = datetime.now(timezone.utc)
    for depth, cert in enumerate(certs):
        alg, bits = key_facts(cert)
        role = "leaf" if depth == 0 else ("root" if cert.subject == cert.issuer else "intermediate")
        chain.append({
            "depth": depth,
            "role": role,
            "subject": cert.subject.rfc4514_string(),
            "cn": cn_of(cert.subject),
            "issuer": cn_of(cert.issuer),
            "key": f"{alg}-{bits}",
            "sig": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "?",
            "not_after": cert.not_valid_after_utc.isoformat(),
        })
        if alg == "RSA" and 0 < bits <= threshold:
            sev = "high" if role != "leaf" else "high"
            findings.append(finding("chain_key", sev, f"{role} {cn_of(cert.subject)} is RSA-{bits}: forgeable if RSA-2048 falls", depth=depth))
        if cert.signature_hash_algorithm and cert.signature_hash_algorithm.name.lower() in ("sha1", "md5"):
            findings.append(finding("sig_hash", "medium", f"{role} signed with {cert.signature_hash_algorithm.name.upper()}", depth=depth))
        if cert.not_valid_after_utc < now:
            findings.append(finding("expiry", "critical", f"{role} expired {cert.not_valid_after_utc:%Y-%m-%d}", depth=depth))
        elif depth == 0 and (cert.not_valid_after_utc - now).days < 30:
            findings.append(finding("expiry", "low", f"leaf expires in {(cert.not_valid_after_utc - now).days} days", depth=depth))

    if proto and proto.startswith("TLSv1.0"):
        findings.append(finding("protocol", "high", f"negotiated {proto}"))
    elif proto and proto.startswith("TLSv1.1"):
        findings.append(finding("protocol", "medium", f"negotiated {proto}"))
    elif proto.startswith("TLSv1.2"):
        findings.append(finding("protocol", "info", f"negotiated {proto} {cipher}".strip()))
    elif proto:
        findings.append(finding("protocol", "ok", f"negotiated {proto} {cipher}".strip()))

    if not any(f["check"] in ("chain_key", "sig_hash", "expiry", "protocol") and f["severity"] != "ok" for f in findings):
        findings.append(finding("chain", "ok", f"no RSA<={threshold} key in any of the {len(certs)} chain certificates"))

    return findings, {"target": target, "protocol": proto, "cipher": cipher, "chain": chain}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", action="append", default=[], help="host or host:port (repeatable)")
    ap.add_argument("--hosts-file", help="file with one host per line")
    ap.add_argument("--threshold", type=int, default=2048)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "low", "info"])
    args = ap.parse_args()

    targets = list(args.host)
    if args.hosts_file:
        targets += [l.strip() for l in Path(args.hosts_file).read_text().splitlines() if l.strip() and not l.startswith("#")]
    if not targets:
        print("no hosts supplied (use --host or --hosts-file)", file=sys.stderr)
        return 2

    all_findings: list[dict] = []
    results = []
    for t in targets:
        host, _, port = t.partition(":")
        findings, ctx = audit_host(host, int(port or 443), args.threshold)
        results.append({**ctx, "worst": worst(findings), "findings": findings})
        all_findings.extend(findings)
        if not args.json:
            print_report(f"X.509 chain · {ctx['target']}", findings, no_color=args.no_color)
            for c in ctx.get("chain", []):
                print(f"  depth {c['depth']}  {c['role']:<12} {c['key']:<12} {c['sig']:<6} {c['cn'][:44]:<44} until {c['not_after'][:10]}")

    if args.json:
        print(json.dumps({"hosts": results, "worst": worst(all_findings)}, indent=2))
    return exit_code(all_findings, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
