# The RSA-2048 dependency surface

The CA analysis answers one question: how much of the TLS trust hierarchy hangs on
2048-bit RSA. This document widens it. RSA-2048 is not only in certificates, it signs
DNS zones, email, identity tokens, software, firmware and legal documents.

Nothing here claims RSA-2048 is broken. The hypothesis stays deliberately pessimistic:
**one primitive falls, everything below inherits the failure.** The point of the map is
to show how many independent systems share that single point of failure.

Legend: **measured** = this repository produces the number; **reasoned** = documented
dependence, no measurement yet; **clear** = not RSA-dependent.

---

## 1. The measured surfaces

### X.509 / TLS: measured

What breaks: a forged intermediate or root mints trusted certificates for any name.

- 20 of 118 CAs in curl's bundle are RSA-2048.
- {{subtree_total}} unexpired certificates are reachable through those roots one level down
  (see [`reports/summary.md`](../reports/summary.md)).
- Endpoint sample (top 300 Tranco domains, 193 reachable from this network):
  **114 (59.1%) serve a chain containing an RSA-2048 certificate**: 29 in the leaf,
  79 through an intermediate, 19 up at the root. `microsoft.com` is
  leaf-2048 → 4096 → 4096 → root-2048; `linkedin.com` is 2048 all the way up.
- Caveat: ~36% of the requested top-300 domains are unreachable from the measurement
  network (egress policy, not TLS failure), so the sample is biased toward reachable
  hosts. Treat 59.1% as a floor on reachable sites, not a census.

Why it matters more than the count: revocation is the only response, and revocation
does not work at internet scale (soft-fail OCSP, CRLs nobody fetches, pinning that
breaks). The practical fix is expiry, which is measured in years.

### DNSSEC: measured

What breaks: **the root KSK is RSA-2048.** Forge it and you can sign a delegation for
`.com` with your own DS record, then sign any domain under it. No CA, no certificate,
no browser warning. DNSSEC-validating resolvers would accept the forged zone as
authentic.

- Root zone: KSK and ZSK both `RSASHA256-2048`.
- 12 of 23 zones measured (root + 22 TLDs) rest on RSA ≤2048.
- Several TLDs (`org`, `info`, `io`, `de`, `eu`, `jp`, `ru`, `cn`) still use
  **RSA-1024 ZSKs**: already below the line where factoring is a nation-state
  capability, not a research project.

This is the highest-leverage row in the table: a single 2048-bit key at the apex of the
DNS hierarchy, and the compromise is invisible to TLS.

### DKIM / email authentication: measured

What breaks: forge mail that passes DKIM for a domain you do not control, and therefore
passes DMARC alignment. Anti-phishing collapses for that domain.

- Every DKIM key found in the sample is RSA ≤2048: 11 records at RSA-1024, 8 at
  RSA-2048 (19/19 records across 8/20 probed domains).
- RSA-1024 DKIM is not a future problem, it is a present one.
- Under-count: selectors are not enumerable in DNS, so only common ones were probed.

### OIDC / JWT: measured

What breaks: mint ID tokens and access tokens for any user at any relying party that
trusts the issuer. No password, no session, no phishing.

- 9 of 12 readable issuers sign with RSA-2048 (Google, Microsoft, Apple, GitLab,
  OneLogin, Slack, Zoom, Atlassian, Dropbox). Salesforce, JumpCloud and LinkedIn use
  RSA-4096.
- Companies that rotated to 4096 prove the migration is a configuration change, not a
  re-architecture, which makes the 2048 holdouts a choice, not a constraint.

---

## 2. Surfaces with the same dependency, not yet measured here

| surface | what the RSA-2048 key protects | if it falls | status |
|---------|-------------------------------|-------------|--------|
| S/MIME email certificates | signing and encryption of mail | signed mail forgery, decrypt historical mail if key transport used | reasoned |
| Authenticode / Windows code signing | executable and driver signatures | sign malware as any vendor; no SmartScreen or driver-loading barrier | reasoned |
| Java JAR signing | `jarsigner` integrity | tampered libraries accepted by legacy verifiers | reasoned |
| Android APK v1/v2 signing | app authenticity for sideloaded apps | malicious updates to sideloaded apps; Play uses its own keys | reasoned |
| APT / YUM repository signing | package metadata and packages | malicious updates to every host using the repo | reasoned |
| UEFI Secure Boot (db/KEK) | bootloader chain | persistent bootkit on Secure Boot machines | reasoned |
| TPM endorsement keys | platform attestation identity | forged attestation, key-sealing bypass | reasoned |
| IPsec / IKEv2 VPN certificates | tunnel authentication | impersonate the VPN concentrator, MITM remote workers | reasoned |
| WPA2/WPA3-Enterprise (EAP-TLS) | RADIUS server certificate | rogue AP accepts credentials from clients | reasoned |
| Kerberos PKINIT | smart-card logon to AD | domain authentication without a password | reasoned |
| PIV / smart cards | badge and logon certificates | clone a badge's identity | reasoned |
| PDF / ODF document signatures | long-term document integrity | forged "signed" contracts; LTV timestamps keep them valid | reasoned |
| Qualified e-signatures (eIDAS and similar) | legal non-repudiation | forged signed documents that verify | reasoned |
| 3-D Secure / EMV scheme keys | some scheme and acquirer signing keys | depends on scheme; card-present EMV is mostly symmetric | reasoned |
| Git commit / tag signing (GPG) | provenance of source | forged releases, poisoned tags | reasoned |
| Caller ID (STIR/SHAKEN) | caller identity tokens, carrier certificates | spoofed calls that pass verification | measured elsewhere: 16 of 19 roots on P-256 |
| Mobile driving licences | state-issued identity attestations | forged licences that verify on a reader | measured elsewhere: 21 of 24 roots on P-256 |
| Passkeys / WebAuthn | per-site login credentials | sign-in as the user without their device | reasoned: ES256 is the default |
| PIV badges | employee logon certificates | physical and logical access as the employee | reasoned |
| SSH user and host keys | server identity, deploy access | MITM on first connect; forged host keys in `known_hosts`? no, pinned keys survive | measured per estate by `credential-audit/audit_ssh.py` |

## 3. Explicitly not affected

Useful for scoping the blast radius, these do not break when RSA-2048 does:

- **WireGuard**, **Ed25519 SSH keys**, **ECDSA/EdDSA certificates and tokens** are untouched by an RSA-only break, but NIST deprecated every curve below 384 bits on 30 December 2026, so they belong to scenario 2 rather than outside the scenarios.
- **AES-GCM/ChaCha20** confidentiality, symmetric keys are not derived from RSA in
  TLS 1.3 (only authentication uses signatures).
- **TOTP/HOTP**: HMAC-SHA1, no RSA. (SHA-1 there is a separate, much smaller issue.)
- **Password hashing** (bcrypt, argon2, scrypt): no RSA.
- **Blockchain signatures**: ECDSA/EdDSA.
- **TLS session resumption** with PSK, no fresh signature, but the original
  handshake still needed one.

## 4. Why the surfaces compound

They are not independent. Consider one actor with a 2048-bit RSA forgery capability and
a single target:

1. Forge a **DNSSEC** delegation to redirect the target's domain.
2. Forge a **DKIM** key to send mail as that domain, passing DMARC.
3. Forge an **OIDC** ID token to log in as any user at a relying party.
4. Forge a **TLS** certificate to intercept everything else.

Each is a full compromise on its own; together they remove the need to attack the
target's infrastructure at all. That is the real argument for treating RSA-2048 as a
single shared dependency rather than a per-system key-size preference.

## 5. What would make this urgent

- A published factoring result or hardware advance that moves RSA-2048 from
  "nation-state, enormous cost" to "well-funded organisation".
- A CRQC timeline shorter than the certificate lifetimes in the table (many roots are
  valid past 2035; DKIM and DNSSEC keys have no expiry at all).
- Evidence that a major validator (browser, resolver, mail provider) will start
  refusing RSA-2048, that converts a confidentiality problem into an availability one.

## 6. What to do with this map

For each row: know your key size, know your rotation path, and prefer the migration
that does not require the old key to stay valid. The cheapest wins are the ones that
are pure configuration, but which configuration depends on what you believe about the
other curves. As of December 2026 the NSA advisory, read by Valsorda, points at 256-bit
elliptic curves as the weaker link, not RSA. If you accept that reading, do not migrate
RSA-2048 to P-256 or Ed25519 as the end state: use ML-DSA/ML-KEM where the software
supports it, and RSA ≥3072 or P-384 as the interim. If you do not accept it, ECDSA
remains the cheapest win for DNSSEC, OIDC and SSH. What is not in dispute: 1024-bit
anything, SHA-1 signatures, and keys with no rotation path go first. The expensive
ones are the roots, because they are baked into trust stores and hardware.

`surface/` contains the scripts that produce the measured rows; the rest of this
document is the specification for what to measure next.
