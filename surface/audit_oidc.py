#!/usr/bin/env python3
"""
OIDC / JWT signing-key fleet audit: how strong are the keys behind "Sign in with ..."?

Every identity provider publishes its signing keys in a JWKS. If an IdP signs ID
tokens with RS256 over a 2048-bit key, an attacker who can forge RSA-2048 can mint
tokens for any user at any relying party that trusts that IdP — no password, no
session, no phishing.

Usage:
    python audit_oidc.py --out data/oidc.json
    python audit_oidc.py --issuer https://accounts.google.com --issuer https://login.microsoftonline.com/common/v2.0
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import requests

ISSUERS = [
    ("Google", "https://accounts.google.com"),
    ("Microsoft", "https://login.microsoftonline.com/common/v2.0"),
    ("Apple", "https://appleid.apple.com"),
    ("Okta demo", "https://dev-000000.okta.com"),
    ("Auth0 demo", "https://demo.auth0.com"),
    ("Keycloak demo", "https://www.keycloak.org/realms/master"),
    ("GitHub", "https://github.com"),
    ("GitLab", "https://gitlab.com"),
    ("Salesforce", "https://login.salesforce.com"),
    ("Ping", "https://auth.pingone.com"),
    ("OneLogin", "https://openid-connect.onelogin.com/oidc"),
    ("JumpCloud", "https://oauth.jumpcloud.com"),
    ("LinkedIn", "https://www.linkedin.com/oauth"),
    ("Slack", "https://slack.com"),
    ("Zoom", "https://zoom.us"),
    ("Box", "https://account.box.com"),
    ("Atlassian", "https://auth.atlassian.com"),
    ("Dropbox", "https://www.dropbox.com"),
]


def fetch(url: str, timeout: int = 20) -> dict:
    r = requests.get(url, timeout=timeout, headers={"User-Agent": "what-if-classic-ciphers-broke/1.0"})
    r.raise_for_status()
    return r.json()


def key_bits(jwk: dict) -> int:
    import base64

    def b64u(s: str) -> bytes:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

    if jwk.get("kty") == "RSA" and jwk.get("n"):
        return int.from_bytes(b64u(jwk["n"]), "big").bit_length()
    if jwk.get("kty") == "EC":
        return {"P-256": 256, "P-384": 384, "P-521": 521}.get(jwk.get("crv", ""), 0)
    if jwk.get("kty") == "OKP":
        return 256
    if jwk.get("kty") == "oct":
        return 0
    return 0


def audit(name: str, issuer: str) -> dict:
    out: dict = {"name": name, "issuer": issuer, "status": "ok", "keys": [], "algs": []}
    try:
        disc = fetch(issuer.rstrip("/") + "/.well-known/openid-configuration")
        out["discovery"] = True
        out["algs"] = disc.get("id_token_signing_alg_values_supported") or []
        jwks_uri = disc.get("jwks_uri")
        if jwks_uri:
            jwks = fetch(jwks_uri)
            for k in jwks.get("keys", []):
                out["keys"].append({
                    "kid": (k.get("kid") or "")[:16],
                    "kty": k.get("kty"),
                    "alg": k.get("alg"),
                    "use": k.get("use"),
                    "bits": key_bits(k),
                })
    except Exception as exc:  # noqa: BLE001
        # Not every issuer hosts discovery on its own domain; try the JWKS path directly.
        try:
            jwks = fetch(issuer.rstrip("/") + "/.well-known/jwks.json")
            for k in jwks.get("keys", []):
                out["keys"].append({"kid": (k.get("kid") or "")[:16], "kty": k.get("kty"),
                                    "alg": k.get("alg"), "use": k.get("use"), "bits": key_bits(k)})
        except Exception as exc2:  # noqa: BLE001
            out["status"] = "error"
            out["error"] = f"{type(exc).__name__}/{type(exc2).__name__}"

    rsa = [k for k in out["keys"] if k["kty"] == "RSA"]
    weak = [k for k in rsa if 0 < k["bits"] <= 2048]
    if out["status"] == "error":
        out["severity"] = "medium"
        out["note"] = "could not read discovery or JWKS"
    elif weak:
        out["severity"] = "high"
        out["note"] = f"{len(weak)} RSA-{min(k['bits'] for k in weak)} signing key(s)"
    elif rsa:
        out["severity"] = "ok"
        out["note"] = f"{len(rsa)} RSA-{min(k['bits'] for k in rsa)} signing key(s)"
    else:
        out["severity"] = "ok"
        out["note"] = "no RSA signing keys"
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--issuer", action="append", default=[])
    ap.add_argument("--out", default="data/oidc.json")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    targets = [(u, u) for u in args.issuer] or ISSUERS
    results = [audit(name, issuer) for name, issuer in targets]
    affected = [r for r in results if r["severity"] == "high"]
    read = [r for r in results if r["status"] == "ok"]

    if not args.json:
        for r in results:
            keys = ", ".join(f"{k['kty']}-{k['bits']}" for k in r["keys"][:4]) or "—"
            print(f"{r['severity'].upper():<8} {r['name']:<16} {keys:<48} {r['note']}")

    doc = {
        "schema": "oidc-audit/v1",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "issuers_probed": len(results),
        "issuers_readable": len(read),
        "issuers_with_rsa2048": len(affected),
        "results": results,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2) + "\n")
    if args.json:
        print(json.dumps(doc, indent=2))
    else:
        print(f"\n{len(affected)}/{len(read)} readable issuers sign with RSA<=2048 · wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
