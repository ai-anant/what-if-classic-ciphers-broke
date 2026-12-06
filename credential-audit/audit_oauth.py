#!/usr/bin/env python3
"""
Audit OAuth / OIDC material: bearer tokens (opaque or JWT), the provider's signing
algorithms and key sizes, and client-secret strength.

An opaque token has no crypto to analyse, so the script either introspects it
(RFC 7662) or reports what can be inferred from its format and from provider
metadata. JWT-shaped tokens are handed to audit_jwt's checks.

Usage:
    python audit_oauth.py --issuer https://accounts.example.com
    python audit_oauth.py --issuer https://accounts.example.com --token "$ACCESS_TOKEN" \
        --introspect https://accounts.example.com/oauth2/introspect
    python audit_oauth.py --token "$ID_TOKEN" --jwks https://accounts.example.com/jwks
    python audit_oauth.py --client-secret "$SECRET"
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_jwt import JWT_RE, analyse, load_jwks  # noqa: E402
from common import (  # noqa: E402
    b64url_decode,
    exit_code,
    finding,
    print_report,
    secret_bytes,
    shannon_bits_per_char,
    worst,
)


def discovery(issuer: str) -> dict:
    url = issuer.rstrip("/") + "/.well-known/openid-configuration"
    r = requests.get(url, timeout=30)
    r.raise_for_status()
    return r.json()


def check_provider(doc: dict, threshold: int) -> tuple[list[dict], list[dict]]:
    findings, keys = [], []
    algs = doc.get("id_token_signing_alg_values_supported") or []
    if any(a.lower() == "none" for a in algs):
        findings.append(finding("id_token_alg", "critical", "provider advertises 'none' as a signing algorithm"))
    if any(a.startswith("RS") or a.startswith("PS") for a in algs):
        findings.append(finding("id_token_alg", "info", f"RSA signing offered: {', '.join(a for a in algs if a[0] in 'RP') or 'RS*'}"))

    auth_methods = doc.get("token_endpoint_auth_methods_supported") or []
    if "none" in auth_methods:
        findings.append(finding("client_auth", "medium", "public clients allowed (token_endpoint_auth_methods_supported=none)"))
    if "client_secret_post" in auth_methods:
        findings.append(finding("client_auth", "low", "client_secret_post supported: secrets travel in request body"))

    jwks_uri = doc.get("jwks_uri")
    if jwks_uri:
        try:
            r = requests.get(jwks_uri, timeout=30)
            r.raise_for_status()
            keys = r.json().get("keys", [])
        except Exception as exc:  # noqa: BLE001
            findings.append(finding("jwks", "medium", f"could not fetch jwks_uri: {exc}"))
        for k in keys:
            if k.get("kty") == "RSA" and k.get("n"):
                bits = int.from_bytes(b64url_decode(k["n"]), "big").bit_length()
                if bits <= threshold:
                    findings.append(finding("signing_key", "high",
                                            f"RSA-{bits} signing key {k.get('kid', '')}: forgeable if RSA-2048 falls"))
                else:
                    findings.append(finding("signing_key", "ok", f"RSA-{bits} signing key {k.get('kid', '')}"))
    if doc.get("end_session_endpoint") is None:
        findings.append(finding("logout", "info", "no end_session_endpoint (no RP-initiated logout)"))
    return findings, keys


def introspect(endpoint: str, token: str, client_id: str | None, client_secret: str | None) -> dict:
    auth = (client_id, client_secret) if client_id and client_secret else None
    r = requests.post(endpoint, data={"token": token, "token_type_hint": "access_token"}, auth=auth, timeout=30)
    r.raise_for_status()
    return r.json()


def check_secret(secret: str) -> list[dict]:
    findings = []
    est = secret_bytes(secret)
    if len(secret) < 16:
        findings.append(finding("client_secret", "critical", f"{len(secret)} chars — trivially guessable"))
    elif len(secret) < 32:
        findings.append(finding("client_secret", "medium", f"{len(secret)} chars (~{est:.0f} bits upper bound)"))
    else:
        findings.append(finding("client_secret", "ok", f"{len(secret)} chars (~{est:.0f} bits upper bound)"))
    if len(set(secret)) < 8:
        findings.append(finding("client_secret", "high", f"only {len(set(secret))} distinct characters"))
    if secret.lower() in {"changeme", "secret", "password", "client_secret", "test", "demo"}:
        findings.append(finding("client_secret", "critical", "dictionary default value"))
    findings.append(finding("client_secret", "info", f"Shannon entropy {shannon_bits_per_char(secret):.2f} bits/char"))
    return findings


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--issuer", help="OIDC issuer; discovery document is fetched from it")
    ap.add_argument("--token", action="append", default=[])
    ap.add_argument("--introspect", help="RFC 7662 introspection endpoint")
    ap.add_argument("--client-id", default=os.environ.get("OAUTH_CLIENT_ID"))
    ap.add_argument("--client-secret", default=os.environ.get("OAUTH_CLIENT_SECRET"))
    ap.add_argument("--jwks", help="override JWKS for JWT-shaped tokens")
    ap.add_argument("--key", help="PEM key for JWT-shaped tokens")
    ap.add_argument("--threshold", type=int, default=2048)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "low", "info"])
    args = ap.parse_args()

    findings: list[dict] = []
    keys: list[dict] = []
    context: dict = {}

    if args.issuer:
        try:
            doc = discovery(args.issuer)
            context.update({
                "issuer": doc.get("issuer"),
                "authorization_endpoint": doc.get("authorization_endpoint"),
                "token_endpoint": doc.get("token_endpoint"),
                "signing_algs": doc.get("id_token_signing_alg_values_supported"),
                "pkce": "S256" in (doc.get("code_challenge_methods_supported") or []),
            })
            pf, keys = check_provider(doc, args.threshold)
            findings.extend(pf)
            if not context["pkce"]:
                findings.append(finding("pkce", "medium", "S256 PKCE not advertised"))
        except Exception as exc:  # noqa: BLE001
            findings.append(finding("discovery", "critical", f"cannot read OIDC discovery: {exc}"))

    jwt_keys = keys or load_jwks(args)
    for i, token in enumerate(args.token, 1):
        label = f"token {i}"
        if JWT_RE.match(token):
            jf, summary = analyse(token, jwt_keys, args.threshold)
            for f in jf:
                f["token"] = label
            findings.extend(jf)
            context[label] = {"format": "jwt", **summary}
        else:
            bits = len(token) * shannon_bits_per_char(token)
            findings.append(finding("format", "info", f"opaque token, {len(token)} chars (~{bits:.0f} bits observed entropy)", token=label))
            if len(token) < 24:
                findings.append(finding("format", "high", "opaque token shorter than 24 chars", token=label))
            if args.introspect:
                try:
                    res = introspect(args.introspect, token, args.client_id, args.client_secret)
                    context[label] = {"format": "opaque", "introspection": res}
                    if not res.get("active"):
                        findings.append(finding("introspection", "info", "token is inactive", token=label))
                    else:
                        findings.append(finding("introspection", "ok", f"active · scope={res.get('scope')} · client={res.get('client_id')}", token=label))
                        if res.get("exp") is None:
                            findings.append(finding("introspection", "medium", "active token with no exp", token=label))
                        if res.get("aud") is None:
                            findings.append(finding("introspection", "medium", "active token with no audience", token=label))
                except Exception as exc:  # noqa: BLE001
                    findings.append(finding("introspection", "medium", f"introspection failed: {exc}", token=label))
            else:
                findings.append(finding("introspection", "medium", "no --introspect endpoint: token semantics unverified", token=label))

    if args.client_secret:
        findings.extend(check_secret(args.client_secret))

    if not findings:
        findings.append(finding("scan", "info", "nothing to audit — pass --issuer, --token or --client-secret"))

    if args.json:
        print(json.dumps({"context": context, "findings": findings, "worst": worst(findings)}, indent=2))
    else:
        print_report("OAuth / OIDC audit", findings, no_color=args.no_color)
        if context:
            print("\ncontext:")
            for k, v in context.items():
                print(f"  {k}: {json.dumps(v)[:160]}")
    return exit_code(findings, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
