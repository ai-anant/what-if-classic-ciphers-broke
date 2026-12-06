#!/usr/bin/env python3
"""Shared helpers for the credential audit scripts."""

from __future__ import annotations

import base64
import json
import math
import re
import struct
import sys
from pathlib import Path
from typing import Any, Iterable

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "ok": 5}

C_RED, C_YEL, C_GRN, C_DIM, C_RST = "\033[31m", "\033[33m", "\033[32m", "\033[2m", "\033[0m"


def color(sev: str, text: str, enabled: bool) -> str:
    if not enabled:
        return text
    return {
        "critical": f"{C_RED}{text}{C_RST}",
        "high": f"{C_RED}{text}{C_RST}",
        "medium": f"{C_YEL}{text}{C_RST}",
        "low": f"{C_DIM}{text}{C_RST}",
        "info": f"{C_DIM}{text}{C_RST}",
        "ok": f"{C_GRN}{text}{C_RST}",
    }.get(sev, text)


def finding(check: str, severity: str, message: str, **extra: Any) -> dict[str, Any]:
    return {"check": check, "severity": severity, "message": message, **extra}


def worst(findings: Iterable[dict]) -> str:
    sevs = [f["severity"] for f in findings] or ["ok"]
    return min(sevs, key=lambda s: SEVERITY_ORDER.get(s, 9))


def b64url_decode(data: str) -> bytes:
    data = data.strip()
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def b64_decode(data: str) -> bytes:
    data = re.sub(r"\s+", "", data)
    pad = "=" * (-len(data) % 4)
    return base64.b64decode(data + pad)


def mpint_bits(raw: bytes) -> int:
    """Bit size of a big-endian unsigned integer."""
    return int.from_bytes(raw, "big").bit_length()


def ssh_blob_key(b64: str) -> tuple[str, int, dict]:
    """Decode an SSH public key blob -> (type, bits, details)."""
    return parse_ssh_blob_bytes(b64_decode(b64))


def parse_ssh_blob_bytes(buf: bytes) -> tuple[str, int, dict]:
    if len(buf) < 4:
        raise ValueError("short blob")
    (tlen,) = struct.unpack(">I", buf[:4])
    ktype = buf[4:4 + tlen].decode("ascii", "replace")
    rest = buf[4 + tlen:]
    details: dict[str, Any] = {}

    def take(n: int) -> bytes:
        nonlocal rest
        out, rest = rest[:n], rest[n:]
        return out

    def read_string() -> bytes:
        (n,) = struct.unpack(">I", take(4))
        return take(n)

    if ktype == "ssh-rsa":
        read_string()          # e
        n = read_string()      # n
        return ktype, mpint_bits(n), details
    if ktype == "ssh-dss":
        return ktype, 1024, details
    if ktype.startswith("ecdsa-sha2-"):
        curve = read_string().decode()
        details["curve"] = curve
        bits = {"nistp256": 256, "nistp384": 384, "nistp521": 521}.get(curve, 0)
        return ktype, bits, details
    if ktype == "ssh-ed25519":
        return ktype, 256, details
    if ktype in ("sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"):
        return ktype, 256, details
    return ktype, 0, details


OPENSSH_MAGIC = b"openssh-key-v1\x00"


def openssh_private_pubkey(raw: bytes) -> tuple[str, int, dict] | None:
    """Extract the public half of an openssh-key-v1 private key file (works when encrypted)."""
    try:
        body = raw.split(b"-----BEGIN OPENSSH PRIVATE KEY-----", 1)[1]
        body = body.split(b"-----END OPENSSH PRIVATE KEY-----", 1)[0]
        blob = b64_decode(body.decode("ascii", "replace"))
        if not blob.startswith(OPENSSH_MAGIC):
            return None
        rest = blob[len(OPENSSH_MAGIC):]
        pos = 0

        def read_string() -> bytes:
            nonlocal pos
            (n,) = struct.unpack(">I", rest[pos:pos + 4])
            pos += 4
            out = rest[pos:pos + n]
            pos += n
            return out

        read_string()  # ciphername
        read_string()  # kdfname
        read_string()  # kdfoptions
        pos += 4       # nkeys
        return parse_ssh_blob_bytes(read_string())
    except Exception:
        return None


SSH_TYPE_RE = re.compile(
    r"(^|\s)(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|"
    r"sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+([A-Za-z0-9+/=]+)"
)


def verdict_for_key(ktype: str, bits: int, threshold: int = 2048) -> tuple[str, str]:
    """(severity, note) for a key given the RSA-2048-breaks hypothesis."""
    if ktype == "ssh-rsa":
        if bits <= 1024:
            return "critical", f"RSA-{bits}: already below modern minimum"
        if bits <= threshold:
            return "high", f"RSA-{bits}: forgeable if RSA-2048 falls"
        return "ok", f"RSA-{bits}: survives"
    if ktype == "ssh-dss":
        return "critical", "DSA-1024: deprecated, forgeable today"
    if ktype.startswith("ecdsa"):
        return "ok", f"ECDSA-{bits}: not an RSA dependency"
    if "ed25519" in ktype:
        return "ok", "Ed25519: not an RSA dependency"
    return "info", f"{ktype}-{bits}: unclassified"


def print_report(title: str, findings: list[dict], no_color: bool = False, as_json: bool = False) -> None:
    if as_json:
        print(json.dumps({"title": title, "worst": worst(findings), "findings": findings}, indent=2))
        return
    print(f"\n{title}")
    print("=" * len(title))
    for f in sorted(findings, key=lambda x: SEVERITY_ORDER.get(x["severity"], 9)):
        tag = color(f["severity"].upper().ljust(8), f["severity"], not no_color)
        print(f"  {tag} {f['check']:<18} {f['message']}")
    print(f"\noverall: {worst(findings).upper()}")


def exit_code(findings: list[dict], fail_on: str = "high") -> int:
    limit = SEVERITY_ORDER.get(fail_on, 1)
    return 1 if any(SEVERITY_ORDER.get(f["severity"], 9) <= limit for f in findings) else 0


def check_rsa_key_file(path: Path) -> dict[str, Any] | None:
    """Describe a PEM/OpenSSH key file without needing its passphrase where possible."""
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    text = raw[:4000].decode("utf-8", "replace")
    header = None
    for h in ("OPENSSH PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY",
              "ENCRYPTED PRIVATE KEY", "PRIVATE KEY", "PGP PRIVATE KEY BLOCK"):
        if f"BEGIN {h}" in text:
            header = h
            break
    if header is None:
        return None

    info: dict[str, Any] = {"path": str(path), "format": header, "encrypted": False,
                            "ktype": "unknown", "bits": 0}
    if "ENCRYPTED" in header or "Proc-Type: 4,ENCRYPTED" in text:
        info["encrypted"] = True

    if header == "OPENSSH PRIVATE KEY":
        pub = openssh_private_pubkey(raw)
        if pub:
            info.update(ktype=pub[0], bits=pub[1])
        if not info["encrypted"]:
            try:
                from cryptography.hazmat.primitives import serialization

                key = serialization.load_ssh_private_key(raw, password=None)
                info.update(encrypted=False, ktype=_ktype(key), bits=_kbits(key))
            except TypeError as exc:
                if any(w in str(exc).lower() for w in ("encrypt", "password")):
                    info["encrypted"] = True
            except Exception:
                pass
    elif header in ("RSA PRIVATE KEY", "EC PRIVATE KEY", "PRIVATE KEY", "DSA PRIVATE KEY"):
        try:
            from cryptography.hazmat.primitives import serialization

            key = serialization.load_pem_private_key(raw, password=None)
            info.update(ktype=_ktype(key), bits=_kbits(key))
        except TypeError as exc:
            if any(w in str(exc).lower() for w in ("encrypt", "password")):
                info["encrypted"] = True
        except Exception:
            pass
    return info


def _ktype(key: Any) -> str:
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa

    if isinstance(key, rsa.RSAPrivateKey):
        return "ssh-rsa"
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return f"ecdsa-sha2-{key.curve.name}"
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return "ssh-ed25519"
    if isinstance(key, dsa.DSAPrivateKey):
        return "ssh-dss"
    return "unknown"


def _kbits(key: Any) -> int:
    from cryptography.hazmat.primitives.asymmetric import ed25519

    if isinstance(key, ed25519.Ed25519PrivateKey):
        return 256
    return getattr(key, "key_size", 0) or 0


def human_int(n: int) -> str:
    return f"{n:,}"


def shannon_bits_per_char(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def guess_charset(s: str) -> int:
    size = 0
    if re.search(r"[a-z]", s):
        size += 26
    if re.search(r"[A-Z]", s):
        size += 26
    if re.search(r"[0-9]", s):
        size += 10
    if re.search(r"[^A-Za-z0-9]", s):
        size += 33
    return size or 1


def secret_bytes(s: str) -> float:
    return len(s) * math.log2(guess_charset(s)) if s else 0.0


def die(msg: str) -> "None":
    print(f"error: {msg}", file=sys.stderr)
    raise SystemExit(2)
