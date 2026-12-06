#!/usr/bin/env python3
"""
Audit SSH keys for RSA dependence: private keys, authorized_keys, known_hosts and
sshd_config. Answers one question per key: does this key still work for an attacker
once RSA-2048 is forgeable?

Usage:
    python audit_ssh.py --path ~/.ssh --path /etc/ssh --sshd-config /etc/ssh/sshd_config
    python audit_ssh.py --scan /home --json > ssh-audit.json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    SSH_TYPE_RE,
    check_rsa_key_file,
    exit_code,
    finding,
    print_report,
    ssh_blob_key,
    verdict_for_key,
    worst,
)

WEAK_SSHD = {
    "ssh-rsa": "SHA-1 RSA signatures (ssh-rsa) enabled",
    "diffie-hellman-group1-sha1": "1024-bit DH group1 key exchange",
    "diffie-hellman-group14-sha1": "SHA-1 DH key exchange",
    "3des-cbc": "3DES cipher",
    "arcfour": "RC4 cipher",
    "arcfour128": "RC4 cipher",
    "arcfour256": "RC4 cipher",
    "hmac-md5": "MD5 MAC",
    "hmac-sha1-96": "truncated SHA-1 MAC",
}


def scan_private_keys(roots: list[Path]) -> list[Path]:
    found: list[Path] = []
    for root in roots:
        if root.is_file():
            found.append(root)
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "__pycache__")]
            for name in filenames:
                p = Path(dirpath) / name
                try:
                    if p.stat().st_size > 64_000:
                        continue
                    head = p.read_bytes()[:200]
                except OSError:
                    continue
                if b"PRIVATE KEY-----" in head and b"CERTIFICATE" not in head:
                    found.append(p)
    return found


def scan_key_lists(roots: list[Path]) -> list[tuple[Path, int, str, str]]:
    """(file, lineno, type, b64) for every key line in authorized_keys / *.pub / known_hosts."""
    out = []
    for root in roots:
        candidates: list[Path] = []
        if root.is_file():
            candidates = [root]
        else:
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "__pycache__")]
                for name in filenames:
                    if name in ("authorized_keys", "authorized_keys2", "known_hosts") or name.endswith(".pub"):
                        candidates.append(Path(dirpath) / name)
        for path in candidates:
            try:
                lines = path.read_text(errors="replace").splitlines()
            except OSError:
                continue
            for i, line in enumerate(lines, 1):
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                m = SSH_TYPE_RE.search(line)
                if m:
                    out.append((path, i, m.group(2), m.group(4)))
    return out


def audit_sshd_config(path: Path) -> list[dict]:
    findings = []
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return findings
    for i, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        key, _, value = stripped.partition(" ")
        for token in re.split(r"[,\s]+", value):
            token = token.strip()
            if token in WEAK_SSHD:
                findings.append(finding("sshd_config", "medium", f"{WEAK_SSHD[token]} ({key})", path=str(path), line=i))
        if key.lower() == "permitrootlogin" and value.strip().lower() in ("yes", "prohibit-password", "without-password"):
            findings.append(finding("sshd_config", "low", f"PermitRootLogin {value.strip()}", path=str(path), line=i))
        if key.lower() == "permitemptypasswords" and value.strip().lower() == "yes":
            findings.append(finding("sshd_config", "high", "PermitEmptyPasswords yes", path=str(path), line=i))
    return findings


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--path", action="append", default=[], help="file or directory to scan (repeatable)")
    ap.add_argument("--scan", action="append", default=[], help="recursively scan a directory for any key material")
    ap.add_argument("--sshd-config", action="append", default=[], help="sshd_config file to check (repeatable)")
    ap.add_argument("--threshold", type=int, default=2048)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "low", "info"])
    args = ap.parse_args()

    roots = [Path(os.path.expanduser(p)) for p in args.path] or [
        Path(os.path.expanduser("~/.ssh")), Path("/etc/ssh")
    ]
    roots += [Path(os.path.expanduser(p)) for p in args.scan]

    findings: list[dict] = []
    inventory: list[dict] = []

    for path in scan_private_keys(roots):
        info = check_rsa_key_file(path)
        if not info:
            continue
        sev, note = verdict_for_key(info["ktype"], info["bits"], args.threshold)
        inventory.append({"kind": "private_key", **info})
        findings.append(finding("private_key", sev, f"{note} · {path}", path=str(path), key=f"{info['ktype']}-{info['bits']}"))
        if info["encrypted"]:
            findings.append(finding("passphrase", "ok", f"passphrase-protected · {path}", path=str(path)))
        else:
            findings.append(finding("passphrase", "medium", f"private key is not passphrase-protected · {path}", path=str(path)))

    for path, lineno, ktype, b64 in scan_key_lists(roots):
        try:
            ktype2, bits, _ = ssh_blob_key(b64)
        except Exception:
            continue
        sev, note = verdict_for_key(ktype2, bits, args.threshold)
        if path.name == "known_hosts":
            kind = "known_host"
        elif path.name.endswith(".pub"):
            kind = "pubkey"
        else:
            kind = "authorized_key"
        inventory.append({"kind": kind, "path": str(path), "line": lineno, "ktype": ktype2, "bits": bits})
        if sev == "ok" and kind in ("known_host", "pubkey"):
            continue
        findings.append(finding(kind, sev, f"{note} · {path}:{lineno}", path=str(path), line=lineno, key=f"{ktype2}-{bits}"))

    for cfg in args.sshd_config:
        findings.extend(audit_sshd_config(Path(cfg)))

    if not findings:
        findings.append(finding("scan", "ok", f"no RSA<={args.threshold} key material found in {len(roots)} location(s)"))

    title = f"SSH key audit · threshold RSA<={args.threshold} · {len(inventory)} keys"
    print_report(title, findings, no_color=args.no_color, as_json=args.json)
    if not args.json:
        keys = sum(1 for i in inventory if i["kind"] == "private_key")
        hosts = sum(1 for i in inventory if i["kind"] == "known_host")
        auth = sum(1 for i in inventory if i["kind"] == "authorized_key")
        print(f"\ninventory: {keys} private keys, {auth} authorized_keys entries, {hosts} known_hosts entries")
    return exit_code(findings, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
