#!/usr/bin/env python3
"""
Audit JWT shape and signing-key strength. Decodes without verifying (that is the
point: you are asking what the token depends on, not whether this token is valid).

RSA size is only knowable from the verifier's key material, so pass --jwks or --key.

Usage:
    python audit_jwt.py --token "$TOKEN" --jwks https://example.com/.well-known/jwks.json
    python audit_jwt.py --file tokens.txt --key public.pem --json
    cat token | python audit_jwt.py --stdin
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import b64url_decode, exit_code, finding, mpint_bits, print_report, worst  # noqa: E402

JWT_RE = __import__("re").compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")


def decode_jwt(token: str) -> tuple[dict, dict, str]:
    parts = token.split(".")
    if len(parts) < 2:
        raise ValueError("not a JWT")
    header = json.loads(b64url_decode(parts[0]))
    payload = json.loads(b64url_decode(parts[1]))
    return header, payload, parts[2] if len(parts) > 2 else ""


def jwk_bits(jwk: dict) -> tuple[str, int]:
    kty = jwk.get("kty", "")
    if kty == "RSA":
        return "RSA", mpint_bits(b64url_decode(jwk.get("n", "")))
    if kty == "EC":
        return f"EC ({jwk.get('crv', '?')})", {"P-256": 256, "P-384": 384, "P-521": 521}.get(jwk.get("crv", ""), 0)
    if kty == "OKP":
        return f"OKP ({jwk.get('crv', '?')})", 256 if jwk.get("crv") == "Ed25519" else 456
    if kty == "oct":
        return "HMAC", len(b64url_decode(jwk.get("k", ""))) * 8
    return kty or "unknown", 0


def load_jwks(args) -> list[dict]:
    if args.jwks:
        if args.jwks.startswith("http"):
            r = requests.get(args.jwks, timeout=30)
            r.raise_for_status()
            doc = r.json()
        else:
            doc = json.loads(Path(args.jwks).read_text())
        return doc.get("keys", doc if isinstance(doc, list) else [])
    if args.key:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519

        pem = Path(args.key).read_bytes()
        try:
            pub = serialization.load_pem_public_key(pem)
        except ValueError:
            pub = serialization.load_pem_private_key(pem, password=None).public_key()
        if isinstance(pub, rsa.RSAPublicKey):
            return [{"kty": "RSA", "bits": pub.key_size}]
        if isinstance(pub, ec.EllipticCurvePublicKey):
            return [{"kty": "EC", "crv": pub.curve.name, "bits": pub.curve.key_size}]
        if isinstance(pub, ed25519.Ed25519PublicKey):
            return [{"kty": "OKP", "crv": "Ed25519", "bits": 256}]
    return []


def analyse(token: str, keys: list[dict], threshold: int) -> tuple[list[dict], dict]:
    header, payload, sig = decode_jwt(token)
    alg = (header.get("alg") or "").strip()
    kid = header.get("kid")
    findings: list[dict] = []

    # Pick a key: by kid when present, otherwise the single key if unambiguous.
    candidates = [k for k in keys if not kid or k.get("kid") == kid] or keys
    ktype, kbits = "", 0
    if len(candidates) == 1:
        k = candidates[0]
        if any(f in k for f in ("n", "crv", "k")):
            ktype, kbits = jwk_bits(k)
        else:
            ktype, kbits = k.get("kty", ""), int(k.get("bits", 0) or 0)
    elif candidates:
        sizes = {f"{jwk_bits(k)[0]}-{jwk_bits(k)[1]}" for k in candidates}
        findings.append(finding("jwks", "info", f"kid not matched; {len(candidates)} keys: {', '.join(sorted(sizes))}"))

    if alg.lower() == "none" or alg == "":
        findings.append(finding("alg", "critical", "alg=none (unsigned token)"))
    elif alg.startswith("HS"):
        findings.append(finding("alg", "high", f"{alg} symmetric — no RSA dependency, but key-confusion target if RS* accepted"))
    elif alg.startswith(("RS", "PS")):
        if kbits and kbits <= threshold:
            findings.append(finding("key_size", "high", f"{alg} over RSA-{kbits}: forgeable if RSA-2048 falls"))
        elif kbits:
            findings.append(finding("key_size", "ok", f"{alg} over RSA-{kbits}"))
        else:
            findings.append(finding("key_size", "medium", f"{alg} but signing key size unknown — pass --jwks or --key"))
    elif alg.startswith("ES"):
        findings.append(finding("alg", "ok", f"{alg} ({kbits or '?'}-bit curve) — not an RSA dependency"))
    elif alg == "EdDSA":
        findings.append(finding("alg", "ok", "EdDSA — not an RSA dependency"))
    else:
        findings.append(finding("alg", "medium", f"unrecognised alg {alg!r}"))

    if header.get("jku"):
        findings.append(finding("kid", "high", f"header jku={header['jku']} — remote key source can redirect trust"))
    if header.get("x5u"):
        findings.append(finding("kid", "high", f"header x5u={header['x5u']} — remote certificate source"))
    if isinstance(kid, str) and (".." in kid or "/" in kid or "\\" in kid):
        findings.append(finding("kid", "high", f"kid={kid!r} looks like a path traversal attempt"))
    if "crit" in header:
        findings.append(finding("crit", "low", f"crit header present: {header['crit']}"))

    now = int(time.time())
    exp, iat = payload.get("exp"), payload.get("iat")
    if exp is None:
        findings.append(finding("expiry", "medium", "no exp claim — token does not expire"))
    elif isinstance(exp, (int, float)):
        if exp < now:
            findings.append(finding("expiry", "info", f"expired {datetime.fromtimestamp(exp, timezone.utc):%Y-%m-%d}"))
        elif iat and isinstance(iat, (int, float)) and exp > iat:
            years = (exp - iat) / 31_556_952
            if years > 1:
                findings.append(finding("expiry", "medium", f"lifetime {years:.1f} years"))
            else:
                findings.append(finding("expiry", "ok", f"expires in {(exp - now) / 86400:.0f} days"))
    if isinstance(iat, (int, float)) and iat > now + 300:
        findings.append(finding("iat", "low", "issued in the future"))
    if "aud" not in payload:
        findings.append(finding("audience", "low", "no aud claim"))

    summary = {
        "alg": alg,
        "typ": header.get("typ"),
        "kid": kid,
        "key": f"{ktype}-{kbits}" if ktype else "unknown",
        "iss": payload.get("iss"),
        "sub": payload.get("sub"),
        "aud": payload.get("aud"),
        "scope": payload.get("scope") or payload.get("scp"),
        "exp": datetime.fromtimestamp(exp, timezone.utc).isoformat() if isinstance(exp, (int, float)) else None,
    }
    return findings, summary


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--token", action="append", default=[])
    ap.add_argument("--file", help="file with one token per line")
    ap.add_argument("--stdin", action="store_true")
    ap.add_argument("--jwks", help="JWKS URL or path")
    ap.add_argument("--key", help="PEM public key used to verify")
    ap.add_argument("--threshold", type=int, default=2048)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "low", "info"])
    args = ap.parse_args()

    tokens = list(args.token)
    if args.file:
        tokens += [l.strip() for l in Path(args.file).read_text().splitlines() if l.strip() and not l.startswith("#")]
    if args.stdin or not tokens:
        tokens += [l.strip() for l in sys.stdin if l.strip()]
    if not tokens:
        print("no tokens supplied (use --token, --file or --stdin)", file=sys.stderr)
        return 2

    keys = load_jwks(args)
    all_findings: list[dict] = []
    summaries = []
    for i, token in enumerate(tokens, 1):
        try:
            findings, summary = analyse(token, keys, args.threshold)
        except Exception as exc:  # noqa: BLE001
            findings, summary = [finding("decode", "critical", f"unparseable token: {exc}")], {}
        label = f"token {i}"
        if summary.get("alg"):
            label += f" · {summary['alg']} · {summary.get('iss') or 'no iss'}"
        summaries.append({"token": label, **summary, "worst": worst(findings)})
        for f in findings:
            f["token"] = label
        all_findings.extend(findings)
        if not args.json:
            print_report(f"JWT audit · {label}", findings, no_color=args.no_color)
            if summary:
                print(f"  sub={summary.get('sub')}  aud={summary.get('aud')}  exp={summary.get('exp')}  key={summary.get('key')}")

    if args.json:
        print(json.dumps({"tokens": summaries, "findings": all_findings, "worst": worst(all_findings)}, indent=2))
    return exit_code(all_findings, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
