#!/usr/bin/env python3
"""
Audit the SSH keys a GitHub account publishes, and detect reuse against local files.

GitHub serves every public key on the account at https://github.com/<user>.keys with no
authentication. That is a convenient inventory of your own keys — and a reminder that
anything you add there is public forever.

Usage:
    python audit_github_keys.py --user ai-anant
    python audit_github_keys.py --user ai-anant --local ~/.ssh/authorized_keys --local ~/.ssh/id_ed25519.pub
    python audit_github_keys.py --user ai-anant --json
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "credential-audit"))
from common import SSH_TYPE_RE, b64_decode, ssh_blob_key  # noqa: E402


def fingerprint(b64: str) -> str:
    """OpenSSH SHA256 fingerprint of a public key blob."""
    digest = hashlib.sha256(b64_decode(b64)).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def local_fingerprints(paths: list[Path]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for p in paths:
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            m = SSH_TYPE_RE.search(line)
            if m:
                out.setdefault(fingerprint(m.group(4)), []).append(str(p))
    return out


def audit_user(user: str, local: dict[str, list[str]], threshold: int) -> dict:
    r = requests.get(f"https://github.com/{user}.keys", timeout=20,
                     headers={"User-Agent": "what-if-classic-ciphers-broke/1.0"})
    rec: dict = {"user": user, "status": "ok", "keys": []}
    if r.status_code != 200:
        rec.update(status="error", error=f"HTTP {r.status_code}")
        return rec
    for line in r.text.splitlines():
        m = SSH_TYPE_RE.search(line)
        if not m:
            continue
        ktype, bits, details = ssh_blob_key(m.group(4))
        fp = fingerprint(m.group(4))
        sev = "high" if ktype == "ssh-rsa" and 0 < bits <= threshold else (
            "critical" if ktype == "ssh-dss" else "ok")
        rec["keys"].append({
            "type": ktype,
            "bits": bits,
            "fingerprint": fp,
            "curve": details.get("curve"),
            "severity": sev,
            "reused_locally": local.get(fp, []),
        })
    return rec


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--user", action="append", default=[])
    ap.add_argument("--users-file")
    ap.add_argument("--local", action="append", default=[], help="local key file to check for reuse")
    ap.add_argument("--threshold", type=int, default=2048)
    ap.add_argument("--out")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    users = list(args.user)
    if args.users_file:
        users += [l.strip() for l in Path(args.users_file).read_text().splitlines() if l.strip()]
    if not users:
        print("no user supplied (--user or --users-file)", file=sys.stderr)
        return 2

    local = local_fingerprints([Path(p).expanduser() for p in args.local])
    results = [audit_user(u, local, args.threshold) for u in users]

    for rec in results:
        if rec["status"] != "ok":
            print(f"ERROR    {rec['user']}: {rec['error']}")
            continue
        if not rec["keys"]:
            print(f"{'—':<8} {rec['user']}: no public keys published")
            continue
        for k in rec["keys"]:
            reuse = f"  REUSED in {', '.join(k['reused_locally'])}" if k["reused_locally"] else ""
            print(f"{k['severity'].upper():<8} {rec['user']:<16} {k['type']}-{k['bits']:<5} "
                  f"{k['fingerprint']}{reuse}")
        if not args.json and any(k["severity"] == "ok" for k in rec["keys"]) and len(rec["keys"]) > 1:
            print(f"         {rec['user']}: {len(rec['keys'])} keys published — consider a dedicated key per service")

    doc = {
        "schema": "github-keys-audit/v1",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "threshold_bits": args.threshold,
        "accounts": results,
    }
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(doc, indent=2) + "\n")
    if args.json:
        print(json.dumps(doc, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
