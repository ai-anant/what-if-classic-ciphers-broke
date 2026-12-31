# Guidance

This page lists configuration changes that reduce classical public-key exposure, RSA and
elliptic curves, in systems you run,
and the commands that prove the change took effect. It moves an estate closer to a
PQC-compliant posture. It is not a compliance checklist and does not claim completeness.

The page separates three things. What you can change this week: [Do this first](#do-this-first).
What the ecosystem blocks today: [Ecosystem limits](#ecosystem-limits). What has no
post-quantum upgrade path at all, as of 3 December 2026: [No upgrade path
yet](#no-upgrade-path-yet-as-of-3-december-2026). How the public positions from NIST, the UK,
Germany and the EU compare: [What governments require](#what-governments-require). Deadlines and
the signals worth watching: [Watchlist](#watchlist).

The last two sections are dated. They describe the state of the ecosystem on that date, not a
permanent claim, so re-check before you plan a deadline against them.

Every section has the same three parts. **Change** says what to edit, add or remove.
**Validate** is a command that checks the running service from the client side. **Tools**
names what you need, and the catalogue at the end says where to get it.

[TOC]

## Ecosystem limits

The list below follows a thread by @manicode [[R18]](references.html#r18).
These are ecosystem constraints rather than missing intent, and they are why this page separates
what to change now from what has to wait.

**1. PQC-signed JWTs strain cookie limits.** An ML-DSA-65 signature is 3,309 bytes, which
becomes 4,412 characters once base64url encoded, before any header or claim is added, so a
typical token passes the 4 KB cookie limit. ML-DSA-44 is smaller at about 3,227 characters and
a minimal token can still fit. The wall is at ML-DSA-65 and above.

**2. Public CAs do not issue PQC certificates.** No WebPKI CA signs ML-DSA at the time of
writing, and the CA/Browser Forum work is still in progress. You cannot buy a PQC certificate
for a public hostname.

**3. Large tokens exceed header limits.** nginx defaults to 8 KB header buffers, Apache to
8,190 bytes per request field, and load balancers, API gateways and WAFs add their own
ceilings. A PQC-signed bearer token in an Authorization header hits those limits before it
reaches your application.

**4. PQC enlarges certificate chains.** Every ML-DSA-65 signature is 3,309 bytes against 256
for RSA-2048, and every public key 1,952. A three-certificate chain grows by roughly 10 KB,
which is bytes the client must fetch and parse on every connection.

**5. Larger artifacts cost handshake bandwidth.** An X25519MLKEM768 key share is 1,216 bytes
before any certificate is sent. Multiply that by connections per second and it becomes a
capacity decision, and it lands on mobile networks first.

**6. Cloud KMS support is incomplete.** ML-DSA signing is appearing in some providers, while
ML-KEM decapsulation, key wrapping and audit parity lag behind. Your key stays where the HSM
lets it stay.

**7. Identity providers do not sign with PQC.** No mainstream IdP issues ML-DSA tokens, so a
relying party that insists on PQC tokens has nowhere to get them.

The practical reading is that hybrid key exchange and RSA-4096 are deployable today, DNSSEC
algorithm changes are within your control, and internal PKI can move before anything public
does. Public certificates, tokens and cookies wait on the ecosystem, and that is a matter of
years rather than quarters. For the two changes that are available this week, see
[Do this first](#do-this-first).

## Which scenario you plan for changes the answer

The same move can close one scenario and open another. Read the rest of this page against this
table.

| interim move | helps S1 (RSA-2048) | helps S2 (256-bit EC) | helps S3 (all classical) |
|--------------|---------------------|-----------------------|--------------------------|
| Ed25519 or ECDSA instead of RSA | yes | no, it is the same family | no |
| RSA-4096 instead of RSA-2048 | yes | yes, unless factoring reaches 4096 | no |
| P-384 instead of P-256 | yes | yes, if the advance stops at 256 bits | no |
| ML-KEM and ML-DSA | yes | yes | yes |

Where a section below says "prefer Ed25519", that is a scenario 1 answer. If you are planning for
scenario 2, the interim is RSA-4096 or P-384 and the destination is still post-quantum.

## Do this first

A thread by @samuelstancl [[R19]](references.html#r19) makes the
practical point: if RSA-2048 or 25519 fell, most of the surface would be handled by the large
providers, and an average software company has two things it can do now. Both are checks that
take a minute.

**Check that key exchange is post-quantum.**

```bash
curl -vI --curves X25519MLKEM768 https://your-site.example 2>&1 | grep "SSL connection"
```

Measured on 3 December 2026: this site returns `TLSv1.3 / TLS_AES_128_GCM_SHA256 /
X25519MLKEM768 / RSASSA-PSS`, and cloudflare.com returns the same group with `id-ecPublicKey`
authentication. The key exchange is post-quantum and the authentication is not. Traffic recorded from a
session that used this group cannot be decrypted later by a quantum adversary, while a forged
certificate today is still possible.

You need curl built against OpenSSL 3.5 or later. The curl shipped with macOS predates it.

**Check your SSH key exchange.**

```bash
ssh -v you@server exit 2>&1 | grep "kex: algorithm"
```

Look for `mlkem768x25519-sha256` or `sntrup761x25519-sha512`. On OpenSSH 10.6 and later,
sshd logs a warning by default when a client uses key agreement that is not post-quantum
safe, because `WarnWeakCrypto` is enabled, so the server logs tell you which clients still
need upgrading.

**Move SSH authentication to post-quantum.** OpenSSH 10.6 [[R22]](references.html#r22), released 2026-10-06, enabled the
hybrid `ssh-mldsa44-ed25519` signature. From the release notes:

> All: enable hybrid post-quantum ssh-mldsa44-ed25519 signature algorithm. Note that this no
> longer uses the "@openssh.com" vendor extension suffix that the previous experimental
> implementation used. Keys generated with the previous experimental support must be
> regenerated and/or removed.

Client and server both need 10.6 or later, and any experimental key has to be regenerated.

```bash
ssh -V                        # 10.6 or later
ssh -Q key | grep mldsa       # an @openssh.com suffix means 10.4 or 10.5, regenerate
ssh-keygen -t ssh-mldsa44-ed25519 -f ~/.ssh/id_mldsa -N ""
```

The server's own host identity has to move too. If it stays RSA or Ed25519, the host can
still be impersonated even when your user key cannot.

```sshconfig
Host *
    IdentityFile             ~/.ssh/id_mldsa
    IdentityFile             ~/.ssh/id_ed25519
    PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-ed25519,rsa-sha2-512
```

Order matters: the first identity the server accepts is used, so this tries post-quantum
first and falls back for hosts that have not upgraded. Add the new key everywhere before you
remove anything, or you lock yourself out of the machines that only have the old one.

**Outside your control.** GitHub accepts a limited set of key types, so it has to start
accepting ML-DSA before your account can move. YubiKeys do not support post-quantum keys yet.

Rotate the long-lived secrets that travelled over sessions recorded before post-quantum key
exchange was in place: API tokens, database passwords, deploy keys. Rotation does not undo a
recording, but it limits what a future decryption of that session is worth. Rotate the high-value
ones first rather than treating it as a sweep of everything.

None of this settles whether the threat is real. It is the part of the preparation that is
available today, which is why it sits above the per-system configuration.

## No upgrade path yet, as of 3 December 2026

Every row below was checked on that date and had no post-quantum compliant upgrade path:
either the issuer does not offer one, or no shipping product supports it, or the size does not
fit the transport. None of them is waiting on your configuration. Treat the date as part of the
finding, because some of these will be wrong within a year.

| surface | why there is no path | what to do instead |
|---------|----------------------|--------------------|
| Public TLS certificates | no WebPKI CA issues ML-DSA certificates today; Let's Encrypt aims at ML-DSA Merkle Tree Certificates in early February 2027, Cloudflare at Q1, and GTS revokes its P-256 intermediates within 90 days | keep RSA-4096 on the public side, avoid pinning intermediates, track MTC root-programme support |
| OIDC ID and access tokens | no mainstream identity provider signs ML-DSA, so no JWKS advertises one | keep RS256 or ES256 with a pinned algorithm allowlist; revoke on rotation |
| Session cookies holding signed tokens | 4 KB per-cookie browser limit against a roughly 5 KB ML-DSA-65 JWT | keep HMAC or ES256 cookies, or hold the token server side |
| Bearer tokens in HTTP headers | 8 KB header buffers in nginx, 8,190 bytes per field in Apache, plus gateway and WAF ceilings | prefer opaque references over self-contained tokens |
| GitHub SSH keys | GitHub accepts a limited set of key types, so an ML-DSA key cannot be uploaded | use `ssh-mldsa44-ed25519` for hosts you control, keep Ed25519 for GitHub |
| FIDO2 and YubiKey authenticators | no shipping hardware token supports post-quantum keys as of this date | stay on classical FIDO2, plan for firmware and re-enrolment |
| Cloud KMS | partial ML-DSA signing, rarer ML-KEM decapsulation, uneven key wrapping and audit support | keep keys classical and design the application for crypto-agility |
| Browser TLS authentication | post-quantum certificate authentication in TLS is experimental at browser and CDN edge | rely on hybrid key exchange for confidentiality, which works today |

What this means in practice: the transport can be post-quantum now, the things carried over it
cannot. Plan around confidentiality first, because that is the part the ecosystem already
delivers.

There is no symmetric fallback at organisational scale. Exchanging keys out of band works for a
handful of channels, and stops working the moment the people who need to talk are on different
continents, which is the normal case. If authentication falls, the only real path is post-quantum
signatures, and until a CA or an identity provider ships them the register above is the honest
answer rather than a workaround.

## What governments require

Four public positions, read on 3 December 2026. They agree on the algorithms and disagree on
the tempo, and none of them changes the technical blockers above.

| who | document | algorithms | timeline | hybrid |
|-----|----------|------------|----------|--------|
| US, civil | NIST transition timelines [[R33]](references.html#r33), 30 Dec 2026, superseding IR 8547 | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), plus LMS and XMSS for firmware | **now**: curves below 384 bits (P-256, Ed25519, P-224 and the binary curves) deprecated; finite-field DH and MQV disallowed. After 31 Dec 2027 those curves disallowed. After 31 Dec 2028 RSA and P-384 or larger deprecated. After 31 Dec 2032 all quantum-vulnerable public-key disallowed | not mandated, left to the protocol |
| US, joint (ODNI, ONCD, NSA, CISA, NIST) | USG follow-up joint statement [[R34]](references.html#r34), 30 Dec 2026 | the same ML-KEM, ML-DSA, SLH-DSA | accelerated migration: DSA, deprecated DH groups (IKE 22, 23, 24), pairing-based cryptography, and prime-field EC other than P-384 or P-521, which includes P-256 and Ed25519 | P-384 and P-521 are the approved interim |
| UK | NCSC PQC migration timelines [[R4]](references.html#r4) | the same NIST set | 2028 define goals and complete discovery, 2031 complete the highest-priority migration and refine the plan, 2035 complete | expects hybrid key exchange, and notes no industrial standard for it yet |
| Germany | BSI TR-02102-2 [[R5]](references.html#r5) v2026-01 | hybrid ML-KEM groups | recommends hybrid now, ahead of any deadline | `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` recommended, `X25519MLKEM768` also usable |
| EU | Commission Recommendation, April 2024 [[R6]](references.html#r6) and the roadmap, June 2025 [[R7]](references.html#r7) | the NIST set | a coordinated Member State timetable, with the milestones in the roadmap document | coordination rather than algorithm choice |

The US national security track, CNSA 2.0, is stricter than all four and applies to national
security systems rather than to commercial estates, so it is not compared here.

**Where they agree.** ML-KEM and ML-DSA are the destination, SLH-DSA is the conservative
alternative for signatures, and hybrid deployment is the expected transition path. The dates
used to end in the mid-2030s. From 30 December 2026 the US dates end in 2027 for curves below
384 bits and in 2032 for everything classical, which is the sharpest shift in the table.

**Where they differ.** Germany recommends specific hybrid groups now, the UK sets three
milestones with discovery first, NIST keeps hybrid as a protocol decision, and the EU legislates
coordination rather than technique. The gap between "recommended now" and "disallowed in 2035"
is where most estates will spend the next decade.

**What this means in practice.** Take the strictest schedule that applies to you, which for most
commercial organisations is the UK milestone set or a sector regulator built on it, and treat
the German position as the technical default because it names the groups you can turn on today.
None of these documents issues a certificate, signs a token or raises the header limit in your
proxy, so the dated register of blocked surfaces above still governs what you can finish.

## Watchlist

Deadlines re-checked every quarter, and the signals that would tell you a blocked surface has
cleared. Policy entries below were read from the primary documents on 3 December 2026.

| jurisdiction | instrument | date | what it requires |
|--------------|------------|------|------------------|
| United States, federal | OMB M-26-15 [[R3]](references.html#r3) | 22 Jun 2026 | five phases: discovery 2026 to 2027, pilots 2027 to 2028, prioritised migration 2028 to 2030, signature migration 2031, full migration by 2035 |
| United Kingdom | NCSC migration timelines [[R4]](references.html#r4) | 2025 | 2028 goals and discovery, 2031 highest-priority migration, 2035 complete |
| Germany | BSI TR-02102-2 [[R5]](references.html#r5) | v2026-01 | hybrid key agreement recommended now: `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` under RFC 10024 [[R14]](references.html#r14), with `X25519MLKEM768` usable |
| European Union | Commission Recommendation [[R6]](references.html#r6), roadmap [[R7]](references.html#r7) and the joint statement of 18 member states [[R8]](references.html#r8) | Apr 2024, Jun 2025, Jan 2025 | a coordinated Member State timetable, with the joint statement carrying no legal force |
| Sweden | NCSC recommendations [[R9]](references.html#r9) | 2026 | two deadlines, 2030 and 2035, split by sensitivity |
| Hong Kong | Quantum Preparedness of Hong Kong's Banking Sector [[R10]](references.html#r10) | Jul 2026 | transition for the banking sector between 2030 and 2035 |
| Singapore | Quantum-Safe Migration Handbook [[R11]](references.html#r11) | 2026 | critical information infrastructure: migration plan to the regulator by 31 March 2027, new procurement from 1 January 2028, completion by 31 December 2031 |

Deadlines cluster on 2030 and 2035, with two exceptions: Singapore's 2027 to 2031 sequence for
critical infrastructure, and the US federal phases that start in 2026. Most of them bind a
sector rather than an economy. Read the instrument, not the summary: a sector regulator's circular has more force
than a national strategy and usually arrives earlier.

| signal to watch | what would tell you the blocker cleared |
|-----------------|----------------------------------------|
| public CA PQC certificates | a CA/Browser Forum ballot, then ML-DSA certificates appearing in Certificate Transparency for public names |
| identity provider tokens | a discovery document advertising ML-DSA in `id_token_signing_alg_values_supported` |
| cloud KMS | release notes adding ML-KEM decapsulation, not only ML-DSA signing |
| GitHub and hardware authenticators | supported key lists and firmware naming ML-DSA |
| browser certificate authentication | release notes for post-quantum authentication rather than key exchange |
| DNSSEC | an algorithm registry entry and signer support for ML-DSA |

## What the vendors have committed to

Read from the primary announcements on 6 December 2026. This is the part of the week that can be
checked.

| vendor | commitment | date |
|--------|------------|------|
| Chrome | stops trusting CA keys on ECDSA P-256 | 15 March 2027 [[R23]](references.html#r23) |
| Edge | same P-256 CA distrust, applied to WebView2, plus Merkle Tree Certificates for post-quantum authentication | 15 March 2027, early 2027 [[R26]](references.html#r26) |
| Cloudflare | ready to issue ML-DSA Merkle Tree Certificates, then post-quantum JWT, TLS and SSH across interfaces, then fully post-quantum | Q1 2027, Q2 2027, 2027 [[R24]](references.html#r24) |
| Let's Encrypt | ML-DSA Merkle Tree Certificates generally available, aimed at | early February 2027 [[R27]](references.html#r27) |
| Mozilla | prefer `X25519MLKEM768`, promote P-384 ahead of X25519 and P-256 where hybrid is unavailable; post-quantum authentication already in Firefox for private CAs | rolling, from December 2026 [[R28]](references.html#r28) |
| Google Trust Services | pauses ECDSA issuance until P-384 or stronger intermediates are deployed, revokes all P-256 intermediates within 90 days, MTC test endpoint | by early March 2027, January 2027 [[R30]](references.html#r30) |
| OpenAI and Anthropic | their own migrations brought forward from several years out to | first half of 2027 [[R29]](references.html#r29) |
| Okta | roadmap accelerated through a Cryptography Taskforce | no date given [[R31]](references.html#r31) |

Every claim in the list that circulated this week now resolves to a primary source. Where a
vendor gave a date it is in the table; where it gave only a direction, the table says so.

**What actually changed.** Nobody named a broken algorithm. Mozilla says the nature of the
discoveries was not disclosed to it, and that it understands there has been a substantial advance
in classical cryptanalysis of at least one widely deployed public-key system. OpenAI and Anthropic
say they found weaknesses in the underlying mathematics, that these weaknesses have always
existed, and that the post-quantum standards do not share them.

That is the shape this site was built for. Three scenarios, no claim about which one is live, and
a register that dates every number so a change in the world is visible rather than absorbed.

## Where else P-256 sits, and who can set a date

The web can move on a browser announcement because a root programme exists, certificates renew
automatically and every browser already accepts P-384. Almost nowhere else has those three
things. This inventory follows a survey of the non-web systems [[R25]](references.html#r25).

| system | P-256 today | who can set a date | how the key gets replaced |
|--------|-------------|--------------------|---------------------------|
| Web certificates | 24% of unexpired certificates chain to a P-256 CA | Chrome's root programme, 15 March 2027 | automatic renewal; more than 99% expire before the date |
| Login tokens | most are RSA; ES256 where EC | each site for itself | rotate the key, but every verifier's algorithm allowlist must change first |
| Caller ID (STIR/SHAKEN) | 16 of 19 trusted roots, ES256 tokens | the FCC and the policy administrator | a 2025 revision added P-384 to carrier certificates; carriers must handle a second token algorithm |
| Mobile driving licences | 21 of 24 unexpired roots | each state | stage a new root, then reissue every licence and update every reader in the field |
| PIV employee badges | P-256 on the elliptic-curve cards | the issuing agency | new cards on the reissue cycle, measured in years |
| Passkeys and security keys | ES256 by default; YubiKeys on firmware 5.6 add P-384 | each website | users must register again, one site at a time; there is no root programme |
| Device boot keys | P-256 on parts such as the ESP32-H2 | the manufacturer | shipped devices can take a new key, not a new algorithm |
| DNS root | RSA today, P-256 planned | ICANN and IANA | a P-256 key generation is scheduled for 30 April 2027, with the RSA key retired in 2029 under the plan |

Three things follow from the table.

The closer a key is to signing for everything, the more it is worth attacking, which is why
Chrome started with CA keys and left subscriber keys alone "at this time". That is also why the
systems above with long-lived state or manufacturer roots are the ones with the least room to
move quickly.

Most of them have no authority that can set a date. Passkeys depend on every website adding an
algorithm and every user re-enrolling. A shipped device on P-256 cannot change algorithm at all.

And the DNS root, the strongest single argument for staying on RSA this year, is scheduled to
become a P-256 dependency in 2027. That is a scenario flip worth tracking: the root moves from
scenario 1 to scenario 2 under a plan written before the Chrome announcement.

None of the sources behind this section says what the attack on P-256 is. Chrome named the curve
and a date; NIST's statement of 3 December named no curve at all and said a faster retirement
timeline is coming. Treat the dates as real and the reason as unpublished.

## Community inputs, not sources

Public threads move faster than documents and are worth reading, but they are not evidence. They
are listed here with what each claims and what would settle it, and they are not cited as sources
anywhere on this site.

| input | what it claims | status |
|-------|----------------|--------|
| Thread, 6 December | 256-bit elliptic curves are in trouble, and the cause is quantum circuit optimisation rather than a classical algorithm | unverified: no paper, no identifier, and the author is asking for an arXiv endorsement to publish |
| Thread, 5 December | `secp256r1` is in trouble, and the move to P-384 implies a classical break rather than a quantum one, because P-384 would not survive Shor | contradicted by the author's own follow-up, which argues the opposite; the classical reading does match what Mozilla published |
| Thread, 4 December | post-quantum tokens do not fit in cookies or header limits, and certificate chains grow by kilobytes | checkable, and we checked it: the sizes are in [Ecosystem limits](#ecosystem-limits) |
| Post, 6 December | a ten-point preparation checklist, and an estimate that an attack costs about $12M of compute per key | mostly sound, with three errors worth naming: item 4 says to migrate *using* P-256 CAs when it means away from them, item 1 disables TLS 1.2 outright, and item 6 omits stateful hash-based signatures for firmware. The cost estimate is unverifiable |
| [John D. Cook, 2 December](https://www.johndcook.com/blog/2026/12/02/prepper-cryptography/) | pre-shared symmetric keys exchanged out of band are a fallback if all public-key cryptography fails | **not adopted as guidance**: a courier exchange works for a handful of channels inside one organisation and does not survive contact with a distributed team, and a key list that cannot be rotated is a liability. There is no symmetric substitute at organisational scale |

The rule this section follows: a claim earns a reference only when it comes from the organisation
that made the decision, the standards body that wrote the algorithm, or a document with a date and
an author accountable for it. Everything else lives here. The three threads numbered R18 to R20 are
the exception that proves it: each is cited for a question it raised, and every number taken from
them was checked against a primary source before it reached a table.

## How to prioritise

Rank by what an attacker gains, not by how easy the fix is.

| # | surface | if it falls, an attacker can | fix time |
|---|---------|------------------------------|----------|
| 1 | DNSSEC root or TLD KSK | redirect a whole TLD; TLS still validates the real certificate unless the attacker also obtains one | years |
| 2 | CA root or intermediate | mint trusted certificates for any name | months to years |
| 3 | OIDC, SAML or JWT signing key | mint tokens for any user | days to weeks |
| 4 | DKIM key | send mail that passes DMARC as your domain | hours |
| 5 | Code-signing key | sign malware as you | weeks |
| 6 | SSH host key | impersonate the host on first connection | hours |
| 7 | TLS leaf certificate | impersonate that hostname | hours |
| 8 | Package repository key | ship a malicious update to every host | days |
| 9 | VPN or Wi-Fi server certificate | impersonate the concentrator or access point | days |

Two rules apply throughout. Migrate the key rather than the protocol, since a 4096-bit RSA
key over TLS 1.3 is fine and a 2048-bit one is the exposure. Validate from the client side,
since a config file that reads correctly can still serve the old chain.

Version note, December 2026: Valsorda reads the NSA advisory as 256-bit elliptic curves being
the weaker link, so most sections keep an RSA-4096 path while adding ML-DSA or ML-KEM.

## Running it as a programme

Cryptographic migration is an inventory problem first, an architecture problem second and a
procurement problem third [[R20]](references.html#r20). No tool on this page does the middle or the last one for you.

| stage | what it means | already here | only you can do |
|-------|---------------|--------------|-----------------|
| 1. Inventory | know where cryptography protects data you care about | `credential-audit/`, `surface/audit_*`, the CA analysis | classify the data, give every legacy dependency an owner and a retirement date |
| 2. Key establishment | turn on hybrid key exchange where both ends support it | [Do this first](#do-this-first) | sequence it by exposure, not by convenience |
| 3. Signatures, PKI and identity | the hard track: certificates, tokens, trust anchors | [No upgrade path yet](#no-upgrade-path-yet-as-of-3-december-2026), [Identity](#identity) | architectural change, because a token that no longer fits is a design problem |
| 4. Validation | prove that function, tenant isolation, availability and recovery survived | the Validate commands in every section | failure injection, rollback drills, capacity tests |
| 5. Vendors | make support a contract term rather than a hope | [Watchlist](#watchlist) | open the tickets, ask for dates, put them in the renewal |

Two cautions that the measurements on this site support.

The easy win is genuinely easy, which makes it easy to mistake for progress. Post-quantum key
exchange says nothing about whether the certificate or the token above it can move.

A signature migration is not a size change. A token that will not fit in a cookie is fixed by
holding the token server side, not by hunting for a smaller signature, and a certificate chain
that will not fit in a handshake is a design problem before it is a procurement one.

Make agility a requirement rather than a virtue. The algorithm should be a parameter with a
tested replacement path, and you should exercise that path once before you need it, while the
failure is cheap.

## OpenSSH

**Change.** Stop using 2048-bit RSA for authentication and refuse SHA-1 signatures. These are
separate switches: `ssh-rsa` is the SHA-1 scheme, while `rsa-sha2-256` and `rsa-sha2-512` are
SHA-2 schemes over the same key type.

```sshconfig
# /etc/ssh/sshd_config
HostKey                  /etc/ssh/ssh_host_mldsa_key
HostKey                  /etc/ssh/ssh_host_rsa4096_key
HostKey                  /etc/ssh/ssh_host_ed25519_key   # deprecated by NIST, 30 Dec 2026

HostKeyAlgorithms        ssh-mldsa44-ed25519,rsa-sha2-512,rsa-sha2-256,ssh-ed25519
PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,rsa-sha2-512,rsa-sha2-256,ssh-ed25519
KexAlgorithms            mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
Ciphers                  chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
MACs                     hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
```

```bash
# 10.6 or later; see Do this first for the key setup and the fallback order
ssh-keygen -t ssh-mldsa44-ed25519 -f /etc/ssh/ssh_host_mldsa_key -N "" -C host-mldsa
ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N "" -C host-ed25519
ssh-keygen -t rsa -b 4096 -f /etc/ssh/ssh_host_rsa4096_key -N "" -C host-rsa4096
```

Add the new host key before removing the old one. Removing first locks you out of hosts you
administer with an RSA key.

Ed25519 closes scenario 1 and does nothing for scenario 2. It is also now deprecated policy:
NIST lists Ed25519 among the curves below 384 bits to move off immediately [[R33]](references.html#r33).
For a host identity that leaves RSA-4096 or P-384 as the interim, and `ssh-mldsa44-ed25519` as
the destination.

**Validate.**

```bash
sshd -T | grep -Ei "hostkeyalgorithms|pubkeyaccepted|kexalgorithms"
ssh -Q kex | grep -i mlkem
ssh -o HostKeyAlgorithms=ssh-rsa host true        # must fail, not warn
nmap --script ssh2-enum-algos -p 22 host
```

**Tools.** `ssh` and `sshd`, `nmap`. Or `credential-audit/audit_ssh.py` for a local estate.

## TLS servers

**Change.** Replace the 2048-bit certificate, serve an RSA and an ECDSA pair where clients
need both, and pin a hybrid key exchange group. The group name must exist in your OpenSSL
build.

### nginx

```nginx
ssl_certificate     /etc/ssl/rsa/fullchain4096.pem;
ssl_certificate_key /etc/ssl/rsa/privkey4096.pem;
ssl_certificate     /etc/ssl/ec/fullchain.pem;
ssl_certificate_key /etc/ssl/ec/privkey.pem;

ssl_protocols             TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers off;
ssl_ciphers 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:
             ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:
             ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256';
ssl_conf_command Groups X25519MLKEM768:X25519:P-256;   # hybrid first, classical fallback for old clients

ssl_stapling on;
ssl_stapling_verify on;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
```

`ssl_conf_command` needs nginx 1.19.4 or later against OpenSSL 1.1.1 or later.

### Apache httpd

```apache
SSLProtocol             -all +TLSv1.2 +TLSv1.3
SSLCipherSuite          ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
SSLHonorCipherOrder     off
SSLOpenSSLConfCmd       Groups X25519MLKEM768:X25519:P-256

SSLCertificateFile      /etc/ssl/rsa/fullchain4096.pem
SSLCertificateKeyFile   /etc/ssl/rsa/privkey4096.pem
SSLCertificateFile      /etc/ssl/ec/fullchain.pem
SSLCertificateKeyFile   /etc/ssl/ec/privkey.pem
SSLUseStapling          on
```

Two certificate pairs on one virtual host need httpd 2.4.59 or later.

### Caddy

```caddyfile
example.com {
    tls {
        curves x25519mlkem768 x25519 p256
    }
}
```

### HAProxy

```haproxy
frontend https
    bind :443 ssl crt /etc/haproxy/certs/ alpn h2,http/1.1 curves X25519MLKEM768:X25519:P-256
```

### Envoy

```yaml
common_tls_context:
  tls_params:
    tls_minimum_protocol_version: TLSv1_2
    ecdh_curves: [X25519MLKEM768, X25519, P-256]
  tls_certificates:
    - certificate_chain: { filename: /certs/rsa-chain.pem }
      private_key: { filename: /certs/rsa-key.pem }
```

**Validate.**

```bash
nginx -t || apachectl configtest || haproxy -c -f /etc/haproxy/haproxy.cfg
openssl s_client -connect example.com:443 -servername example.com </dev/null 2>/dev/null \
  | grep -E "Protocol|Cipher|Negotiated TLS1.3 group"
openssl s_client -connect example.com:443 -servername example.com -tls1_2 -cipher 'kRSA' </dev/null
```

The last command must fail. If it returns a cipher, static RSA key exchange is still enabled.

Two mitigations belong beside the certificate change. Monitor Certificate Transparency for
your domains, because a forged certificate is logged even when nobody revokes it, and use
DANE/TLSA where you control both ends, since a pinned hash in DNS does not depend on the
certificate being unforgeable.

An ECDSA certificate is a scenario 1 fix. Under scenario 2 the RSA-4096 half of the pair is the
safer interim, which is why both are configured above rather than one.

If you use Google Trust Services, the order has already been set for you: ECDSA issuance is paused
until P-384 intermediates are deployed, and every P-256 intermediate is revoked within 90 days of
3 December 2026. Their RSA issuing CAs are unchanged. Two practical consequences: do not pin an
intermediate certificate, because the one you pinned is being retired, and make sure your ACME
client can carry an ML-DSA account key, since GTS asks for that ahead of Merkle Tree Certificates.

**Tools.** `openssl` 3.5 or later. `surface/audit_fleet.py` for many hosts at once.

## Mail

**Change.** Rotate DKIM to a new selector and refuse old TLS. DKIM has no atomic replacement,
because mail already in flight must keep validating.

```ini
# Postfix
smtpd_tls_security_level      = may
smtpd_tls_protocols           = >=TLSv1.2
smtpd_tls_mandatory_protocols = >=TLSv1.2
smtpd_tls_cert_file           = /etc/ssl/mail/fullchain4096.pem
smtpd_tls_key_file            = /etc/ssl/mail/privkey4096.pem
smtp_tls_mandatory_protocols  = >=TLSv1.2
```

```ini
# Dovecot
ssl = required
ssl_min_protocol          = TLSv1.2
ssl_prefer_server_ciphers = no
ssl_cert                  = </etc/ssl/mail/fullchain4096.pem
ssl_key                   = </etc/ssl/mail/privkey4096.pem
```

```bash
opendkim-genkey -b 4096 -s s2 -d example.com -D /etc/dkimkeys
# 4096 where verifiers accept it; 2048 is a baseline improvement over 1024, not an S1 fix
# publish s2._domainkey.example.com TXT, switch the signer, retire s1 after a week
```

Publish Ed25519 at `ed25519._domainkey` where verifiers support it, but do not make it the
only path while the curve question is open. S/MIME certificates come from the same CAs, so
the change is a reissue plus a decision about key escrow.

**Validate.**

```bash
openssl s_client -starttls smtp -connect mx.example.com:25 </dev/null 2>/dev/null | grep -E "Protocol|Cipher"
dig +short TXT s2._domainkey.example.com
opendkim-testkey -d example.com -s s2 -vv        # expect "key OK"
```

**Tools.** `openssl`, `dig`, `opendkim-testkey`. `surface/audit_dkim.py` to sweep domains.

## DNS

**Change.** Move off RSA-1024 and plan a KSK rollover. Rollover is pre-publish, switch, retire,
never a hard swap.

```conf
# BIND 9.18+
dnssec-policy "rsa4096" {
    keys {
        ksk key-directory lifetime unlimited algorithm rsasha256 4096;
        zsk key-directory lifetime P30D     algorithm rsasha256 3072;
    };
};
zone "example.com" {
    type primary;
    file "/var/lib/bind/db.example.com";
    dnssec-policy "rsa4096";
    inline-signing yes;
};
```

```bash
rndc dnssec -checkds -key <keyid> published example.com
rndc dnssec -rollover -key <keyid> example.com
```

```yaml
# Knot DNS
policy:
  - id: rsasha4096
    ksk: [{ algorithm: RSASHA256, ksk-size: 4096 }]
    zsk: [{ algorithm: RSASHA256, zsk-size: 2048 }]
```

NSD signs offline, so a rollover is a re-sign and a file replacement. PowerDNS does it in
place.

The built-in BIND default uses ECDSA P-256, which is a scenario 1 answer: under scenario 2 it is
the exposure in another family. Keep the explicit `rsasha256 4096` policy as the interim if both
scenarios matter, and treat ECDSA as a step rather than a destination.

```bash
pdnsutil show-zone example.com
pdnsutil activate-zone-key example.com <keyid>
pdnsutil deactivate-zone-key example.com <old-keyid>
```

**Validate.**

```bash
dig +dnssec +multi DNSKEY example.com @localhost
delv @127.0.0.1 example.com A +rtrace
dnssec-verify -o example.com db.example.com.signed
```

**Tools.** `dig`, `delv`, `dnssec-verify`, `rndc`, `pdnsutil`. `surface/audit_dnssec.py` for
a zone inventory.

## Identity

**Change.** Rotate the signing key and pin an algorithm allowlist in every verifier. A
forged key mints tokens for any user at every relying party that trusts the issuer. ES256 is a
scenario 1 answer only: under scenario 2 an EC signing key is the same exposure in another
family, and ML-DSA is the only move that helps.

```python
ALLOWED = {"RS256", "PS256", "ES256", "EdDSA"}
if header["alg"] not in ALLOWED:
    raise ValueError("unexpected alg")
# and bind the key to this issuer: kid alone is not a trust decision
```

For SAML, reissue the signing certificate and publish both `<KeyDescriptor>` entries during
the overlap. For OAuth `private_key_jwt`, rotate the client key through registration and
publish the new `jwks` before switching. For Kerberos PKINIT, reissue the card certificate.

**Validate.**

```bash
curl -s https://issuer.example.com/.well-known/openid-configuration | jq -r .jwks_uri
curl -s "$(curl -s https://issuer.example.com/.well-known/openid-configuration | jq -r .jwks_uri)" \
  | jq '.keys[] | {kid, kty, alg}'
xmlsec1 --verify --pubkey-cert-pem new-idp.pem --id-attr:ID Assertion response.xml
```

**Tools.** `curl`, `jq`, `xmlsec1`. `surface/audit_oidc.py` to check issuers in bulk, and the
site's Check page for a single token.

## GitHub, Git and CI secrets

**Change.** Rotate GitHub App private keys, scope the installation to the repositories it
needs, and prefer an OIDC-federated short-lived token over a stored key. For commit signing,
add the new key before removing the old one.

```bash
curl -s https://github.com/USERNAME.keys
gh api /app | jq .permissions
gh api /installation/repositories | jq .total_count
```

**Validate.**

```bash
git log --show-signature -1
gh api /app/installations | jq '.[].repository_selection'
```

**Tools.** `gh`, `git`. `surface/audit_github_keys.py` to inventory published keys and spot
reuse against local `authorized_keys`.

## Code and artefact signing

**Change.** Move signing keys to an HSM or hardware token, keep timestamping so existing
signatures outlive the certificate, and verify at the point of use.

```powershell
Get-AuthenticodeSignature .\app.exe | Format-List Status, SignerCertificate, TimeStamperCertificate
```

```bash
jarsigner -verify -verbose -certs app.jar
cosign verify --certificate-identity-regexp '^https://github.com/org/repo/' \
              --certificate-oidc-issuer https://token.actions.githubusercontent.com ghcr.io/org/app:tag
```

APK v2 and v3 signatures cover the whole archive, so rotate through Play App Signing and keep
the upload key separate. Package repository trust is a keyring rather than a certificate, and
a forged repository key is remote code execution on every host that upgrades.

```bash
gpg --show-keys --with-colons /etc/apt/trusted.gpg.d/*.asc | awk -F: '/^pub:/ {print $3" bits, algo "$4}'
```

For firmware and bootloaders the post-quantum option that ships today is a stateful hash-based
signature: LMS, HSS, XMSS or XMSS-MT over SHA-256 or SHAKE256, as allowed by NIST SP 800-208 [[R13]](references.html#r13) and
named in CNSA 2.0 for firmware. Statefulness is the catch. The key carries a counter that must
never repeat and must never be restored from a backup, so the signer belongs in an HSM or a
process with a durable counter.

**Validate.** The commands above are the validation. For a package repository, install a
package signed with the new key and confirm `apt update` or `dnf check-update` succeeds
without warnings.

**Tools.** `jarsigner`, `cosign`, `gpg`, `signtool` or PowerShell on Windows.

## Firmware and platform attestation

**Change.** Rotate the `KEK` before the `db`, because the order is what keeps a machine
bootable. Plan TPM endorsement key re-provisioning as part of hardware refresh.

```bash
mokutil --db | head -40
tpm2_getekcertificate -o ek.pem
openssl x509 -in ek.pem -noout -text | grep -E "Public-Key|Signature Algorithm"
tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements | head
```

**Validate.** After enrolling a `db` entry, sign a test kernel module and confirm it loads
without MOK enrolment prompts. For TPM, confirm the EK certificate chains to a vendor CA and
that `tpm2_quote` succeeds.

**Tools.** `mokutil`, `tpm2-tools`, `openssl`.

## VPN and Wi-Fi

**Change.** Pin the CA in the client profile and prefer ECDSA where both ends support it.
WireGuard is unaffected by scenario 1, since it uses no RSA. Under scenario 2 its X25519
handshake is in scope, and its optional 32-byte preshared key is the only mitigation the protocol
offers, which is symmetric strength rather than post-quantum key agreement.

For IPsec, the symmetric hedge is a post-quantum preshared key (RFC 8784) [[R15]](references.html#r15), which mixes a 256-bit
secret into IKEv2 alongside the classical key exchange. It buys confidentiality against a future
decryption, not authentication: the peer certificate is still classical. A shared secret written
into a config file is only as good as the config management around it.

```bash
# OpenVPN server: refuse anything below TLS 1.2 and require a server certificate
tls-version-min 1.2
remote-cert-tls server
```

```bash
openssl s_client -connect vpn.example.com:443 -showcerts </dev/null 2>/dev/null \
  | openssl x509 -noout -text | grep "Public-Key"
openssl s_client -connect radius.example.com:2083 </dev/null 2>/dev/null | grep -E "Protocol|Cipher"
```

**Validate.** Connect from a client with the pinned CA and confirm a rogue certificate is
rejected. For EAP-TLS, confirm the supplicant logs the server certificate subject it accepted.

**Tools.** `openssl`, `openvpn`, `wpa_supplicant`, `eapol_test`.

## Kubernetes and runtimes

**Change.** Four keys to rotate: ingress certificates, admission webhook CAs, service account
signing keys, and the mesh root.

```bash
kubectl get secrets -A --field-selector type=kubernetes.io/tls
kubectl get --raw /openid/v1/jwks | jq '.keys[] | {kty, alg}'
keytool -list -v -keystore truststore.p12 -storepass changeit | grep -E "Alias|Key algorithm"
```

For service account keys, set `--service-account-signing-key-file` and keep the old key in
`--service-account-key-file` during the overlap. Webhook certificate expiry breaks the cluster
in a way that looks like an unrelated outage, so alert on it.

**Validate.**

```bash
kubectl auth can-i get pods --as system:serviceaccount:default:test
openssl s_client -connect api.example.com:443 </dev/null 2>/dev/null | grep "Public-Key"
psql "host=db sslmode=verify-full" -c 'select 1'
```

**Tools.** `kubectl`, `keytool`, `psql`, `openssl`.

## Libraries

Pick by primitive, not by language.

| stack | first release with support | gives you | check |
|-------|----------------------------|-----------|-------|
| C, general | OpenSSL 3.5.0 | ML-KEM [[R12]](references.html#r12), ML-DSA, SLH-DSA primitives | `openssl list -kem-algorithms` |
| C, TLS | BoringSSL `0.20240913.0`; aws-lc 1.35 for ML-KEM, 1.41 for all ML-DSA sizes | `X25519MLKEM768` and PQ signature APIs | build version |
| Rust | rustls 0.23.22 with `aws-lc-rs`, preferred by default from 0.23.27 | hybrid KEX in the default provider | the `ring` provider has no PQ support |
| Go | 1.24 for ML-KEM, 1.27 for ML-DSA | `crypto/mlkem`, `crypto/mldsa`, hybrid group in the TLS client | `go version` |
| Java | JDK 24 for ML-KEM (JEP 496) and ML-DSA (JEP 497), JDK 27 for hybrid TLS | primitives first, TLS later | `KeyPairGenerator.getInstance("ML-KEM")` |
| .NET | 10.0.0 | `MLKem`, `MLDsa`, `SlhDsa` APIs, subject to the OS backend | `MLKem.IsSupported` |
| Node | 24.6 for ML-DSA, 24.7 for ML-KEM, 24.8 for SLH-DSA | `node:crypto` and WebCrypto, on a supporting OpenSSL | `process.versions.openssl` |
| Python | `cryptography` 44 | ML-KEM key generation | `cryptography.__version__` |

Do not use for anything new: OpenSSL 1.0.2 or 1.1.1, pycrypto, `ssh-rsa` signatures, TLS 1.1,
RSA key transport, MD5 or SHA-1 signatures.

Those are first-supporting releases, and release-level detail for 59 projects with links to the
upstream notes is in the PQ Atlas catalogue [[R32]](references.html#r32). It is community-maintained
and flags itself as pre-release, so use it to find the upstream source and then read that, which is
the rule this site applies everywhere.

Linux distributions lag these versions by a release cycle or two, so the library you have is often
older than the library you need. That is the argument for building from source or for a vendored
toolchain in the services that matter.

Symmetric choices are a policy decision rather than a broken primitive. Where a policy asks for
192-bit security or higher, use AES-256 and SHA-384 or SHA-512. AES-128 and SHA-256 remain
acceptable under NIST guidance; avoiding them is a choice, not a finding.

**Validate.**

```bash
ldd ./app | grep -E "libssl|libcrypto"
openssl version -a
```

**Tools.** The language toolchains listed, plus `ldd` or `otool`.

## Questions for your vendors

Ask for a date and a version. "We are evaluating post-quantum cryptography" is not an answer, and
it should not survive a renewal review.

| vendor | ask | what a yes unlocks |
|--------|-----|--------------------|
| public certificate authority | which CA/Browser Forum ballot, and when, for ML-DSA issuance, and into which logs | the public TLS row in the blocked register |
| identity provider | when will discovery advertise ML-DSA, and in which JWKS | tokens and session cookies |
| cloud KMS | ML-KEM decapsulation, not only ML-DSA signing, plus key wrapping and audit parity | HSM-backed keys |
| SSH and code-signing tooling | ML-DSA key support, and LMS or XMSS for firmware | authentication and firmware signatures |
| network appliances | hybrid key exchange support, and the firmware version that carries it | middleboxes that terminate TLS |

## Definition of done

A stack is out of the RSA-2048 blast radius when four things hold. No RSA key below 3072 is
in a chain you serve, sign with, or trust for authentication. SHA-1 signature schemes are
refused rather than deprioritised. Every signing key has a rotation you have executed at least
once. The validation command for each surface runs in CI against the deployed service.

## Tool catalogue

| tool | used for | where |
|------|----------|-------|
| `openssl` | certificates, TLS probes, key sizes | package `openssl`, 3.5 or later for ML-KEM |
| `ssh`, `sshd` | SSH configuration and algorithm listing | `openssh-server`, `openssh-client` |
| `nmap` | remote algorithm enumeration | package `nmap` |
| `dig`, `delv`, `dnssec-verify` | DNS and DNSSEC checks | `bind9-dnsutils`, `bind9-utils` |
| `rndc`, `pdnsutil` | DNSSEC key operations | BIND, PowerDNS |
| `opendkim-testkey` | DKIM record validation | `opendkim-tools` |
| `xmlsec1` | SAML assertion verification | `xmlsec1` |
| `jq` | reading discovery documents | `jq` |
| `gh`, `git` | App keys, commit signing | `gh`, `git` |
| `jarsigner`, `keytool` | Java signing and keystores | JDK |
| `cosign` | container signatures | Sigstore |
| `gpg` | package repository keys | `gnupg` |
| `mokutil`, `tpm2-tools` | Secure Boot and TPM | `mokutil`, `tpm2-tools` |
| `kubectl` | cluster certificates and tokens | Kubernetes |
| repository scripts | bulk inventory | `credential-audit/`, `surface/` |
