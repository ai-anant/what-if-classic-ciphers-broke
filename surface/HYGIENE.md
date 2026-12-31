# The 10-minute hygiene pass, verified

A shared checklist made the rounds: SSH keys, DKIM bits, HTTPS reality, quiet RSA spots.
Most of it is right, one instruction is over-broad, and one factual justification does
not hold up. This is the version with the checks actually run and the corrections
applied.

Run the checks:

```bash
cd surface
python audit_github_keys.py --user YOURNAME --local ~/.ssh/authorized_keys
python audit_dkim.py --domains-file ../credential-audit/samples/my-domains.txt
cd ../credential-audit && python audit_ssh.py --path ~/.ssh --sshd-config /etc/ssh/sshd_config
```

> **Before following any "move to ECDSA" advice here:** Valsorda reads the December 2026 NSA advisory as 256-bit curves being the weaker link. Swapping RSA-2048 for Ed25519 may trade one dependency for another. Removing 1024-bit keys and SHA-1 is uncontroversial; the curve choice is not settled.

---

## 1. SSH + GitHub: right, but "turn off RSA" is the wrong instruction

**Verified.** `https://github.com/<user>.keys` returns every public key on the account
with no authentication. `ai-anant` publishes a single `ssh-ed25519` key, already the
right shape.

```bash
curl -s https://github.com/YOURNAME.keys
python audit_github_keys.py --user YOURNAME --local ~/.ssh/authorized_keys   # flags reuse
```

Two keys (one GitHub-only, one for servers) is good practice for a different reason than
RSA: blast radius and revocation. Keep it.

**Correction.** "Turn off RSA host/user keys in sshd" throws away working crypto.
`ssh-rsa` (SHA-1 signatures) and `rsa-sha2-256/512` (SHA-2) are different signature
schemes over the same key type, and OpenSSH 10 lists them separately:

```bash
ssh -Q key-sig | grep rsa
# ssh-rsa  ← SHA-1, kill this
# rsa-sha2-256
# rsa-sha2-512
```

What to actually put in `sshd_config`:

```
PubkeyAcceptedAlgorithms -ssh-rsa
HostKeyAlgorithms       -ssh-rsa
KexAlgorithms           -diffie-hellman-group1-sha1,diffie-hellman-group14-sha1
Ciphers                 -3des-cbc,arcfour*
```

A 3072- or 4096-bit RSA user key over `rsa-sha2-512` is the interim. Ed25519 is cheap but NIST
deprecated it on 30 December 2026 along with every curve below 384 bits, so the destination is
`ssh-mldsa44-ed25519`. The failure mode to avoid is an RSA-2048 *host* key: that is what an
attacker forges to MITM first connections.

---

## 2. DKIM: the prefix shortcut is exact; the "already broken" claim is not

**Verified, on real records.** The base64 prefix does identify the key size, because the
DER header encodes the modulus length:

| prefix | key size | from our 19 measured records |
|--------|----------|------------------------------|
| `MIGfMA0` | RSA-1024 | 11 records |
| `MIIBIjAN` | RSA-2048 | 8 records |

Every one of the 19 matched its prefix exactly, `microsoft.com`, `yandex.com`,
`paypal.com s2`, `github.com selector1/k1`, `gitlab.com`, `stripe.com` are on 1024;
`outlook.com`, `proton.me`, `paypal.com s1`, `github.com s1/s2/k2` are on 2048.

**Correction.** There is no public 1024-bit RSA factorisation. The record is RSA-250
(829 bits, February 2020); 1024-bit is 309 digits and remains out of reach for public
research. A search of arXiv for "1024-bit RSA" and for Heninger's recent submissions
turns up nothing matching "real 1024-bit optimizations this month". Rotate anyway, it
is a DNS change, but do not justify it with a break that has not happened.

**Rotation that does not break mail** (DKIM has no "replace", old signatures must keep
validating while in-flight mail is delivered):

1. Generate a new key, publish it as a **new selector**: e.g. `s2._domainkey`.
2. Wait for DNS TTL to expire (hours, not days).
3. Switch the signer to `s2`; keep `s1` published for at least 7 days (the DMARC
   aggregate reports will tell you when old mail stops arriving).
4. Remove `s1`.

If the MTA supports it, Ed25519 DKIM (`k=ed25519`, published at `ed25519._domainkey`)
sidesteps the size question entirely.

---

## 3. HTTPS reality check: accurate, with one thing worth understanding

**Verified here.** OpenSSL 3.5 offered `X25519MLKEM768` and Cloudflare negotiated it by
default against `cloudflare.com`:

```
Negotiated TLS1.3 group: X25519MLKEM768
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
```

So the key exchange is already post-quantum-hybrid on modern client/server pairs. What
that buys is forward secrecy against a future quantum adversary harvesting traffic today.
What it does **not** buy is authentication: the certificate chain is still signed with
RSA or ECDSA, and that is the part RSA-2048 forgery attacks.

**Correction.** "Browsers still trust old RSA root CAs" is true and is the real issue,
but WireGuard does not fix it. A forged certificate produces a valid TLS session to the
attacker; a VPN only helps if the VPN endpoint is itself not impersonated, and it moves
the trust decision, it does not remove it. What actually limits the damage is
certificate transparency (a mis-issued cert becomes public): pinning where you control
both ends, and short lifetimes that force the attacker to keep re-forging.

---

## 4. Quiet RSA spots: right, and there are more of them

Confirmed dependencies worth checking:

- **GitHub App private keys**: RSA-2048 PEM. Anyone holding it can mint installation
  tokens for every repo the app is installed on. Rotate on a schedule; scope the app to
  the minimum repos.
- **GCP service account keys**: RSA-2048. Prefer Workload Identity Federation over
  exported keys; if you must have a key, know where it lives.
- **Local `id_token` verification**: the classic one. An app that fetches a JWKS and
  verifies `RS256` locally accepts anything signed by a forged 2048-bit key. We measured
  9 of 12 major IdPs still signing with RSA-2048 (see
  [`reports/surface.md`](../reports/surface.md)).
- **AWS IAM OIDC/SAML providers**, Azure app registrations with certificate credentials,
  Java keystores, HSM backups, and anything holding a `BEGIN RSA PRIVATE KEY` block in
  CI secrets.
- **PDF/document signing and code signing**: the private keys behind them, not just
  the certificates. See [SURFACE.md](SURFACE.md) §2.

---

## 5. The "totally fine" list: almost

Correct: FileVault/AES disk encryption, password vaults (AES): git-crypt (AES),
HMAC-based auth, Stripe webhook signatures (HMAC-SHA256), S3 SigV4 (HMAC-SHA256),
WireGuard (Curve25519), Signal/WhatsApp (X25519 + Ed25519/AES), TLS 1.3 record
protection, OpenSSH key exchange (hybrid `mlkem768x25519-sha256` by default in OpenSSH
10).

**One correction:** "cookies" is only fine if they are HMAC- or AES-protected. A session
cookie that is an `RS256` JWT is exactly the exposure, the signature is the thing that
breaks. Check with:

```bash
cd ../credential-audit && python audit_jwt.py --token "$COOKIE" --jwks "$JWKS_URL"
```

If it prints `RS256 over RSA-2048`, that cookie is forgeable under the hypothesis
regardless of how strong the encryption around it is.

---

## The 10-minute version

| # | check | pass condition |
|---|-------|----------------|
| 1 | `audit_github_keys.py --user YOU` | no `ssh-rsa`; separate key per service |
| 2 | `sshd -T \| grep -i pubkeyaccepted` | `ssh-rsa` absent, `rsa-sha2-512` present |
| 3 | `audit_dkim.py` on your domains | no record starting `MIGfMA0` |
| 4 | `audit_jwt.py` on your session token | not `RS256 over RSA-2048` |
| 5 | inventory of `BEGIN RSA PRIVATE KEY` in CI secrets | each one has an owner and a rotation date |
