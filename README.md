# what-if-classic-ciphers-broke

**What actually breaks if classical public-key cryptography falls?**

**Live findings: https://ai-anant.github.io/what-if-classic-ciphers-broke/**

The tagline is **the PQC world ahead**. History before this repository was split out lives in
`ai-anant/broken-rsa-2048-hypothesis`.

Not a thought experiment about factoring. A measurement of what breaks when the two key
families we deploy, RSA and elliptic curves, are forgeable. The repository name predates the
widening: the hypothesis started at RSA-2048 and now covers three scenarios, S1 RSA-2048,
S2 256-bit elliptic curves, and S3 all classical public-key cryptography.

The premise is deliberately pessimistic: assume a cryptographically relevant
adversary can forge RSA-2048 signatures tomorrow. Everything signed by an RSA-2048
key becomes forgeable without breaking any other primitive. This repository measures
the blast radius, on a schedule, from public data.

## Why this exists

Three documents set the context, in the order they matter:

1. **CIRG, [Initial Assessment of Anthropic's Findings on Lattice Cryptography](https://cirg.org/statements/1/)** (30 Nov 2026): the quantum, quasi-polynomial attack on certain module-lattice problems is *galactic* in cost at ML-KEM/ML-DSA parameters, with no classical improvement. It reinforces migration; it does not break a deployed standard today.
2. **NSA, [NSA advises immediate transition to post-quantum cryptography to protect national security](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)** (Dec 2026): accelerate the transition now: *“Organizations must prioritize the transition to PQC before outdated systems can be exploited.”*
3. **Filippo Valsorda, [What to Make of the NSA Advisory](https://words.filippo.io/nsa-advisory/)** (2 Dec 2026): reads it as 256-bit elliptic curves being the likely weak link, RSA and P-384 possibly acceptable as an interim, and ML-DSA/ML-KEM the destination.

None of them says RSA-2048 is broken. That is the gap this repository fills: the
advisories tell you to move, not what your own estate depends on.

> Status: **v1: harness + first snapshot (2026-11-30).**
> The CA analysis refreshes every 3 days (`scripts/refresh.sh`, incremental) and commits
> its data. Numbers reported here are always traceable to a commit and a timestamp.

---

## The hypothesis

Three falsifiable claims, spelled out in [HYPOTHESIS.md](HYPOTHESIS.md):

| # | Claim | Falsified if |
|---|-------|--------------|
| H1 | A non-trivial share of CAs in curl's trust store still use RSA ≤2048 | the share is ~0% |
| H2 | Those CAs still have live, unexpired certificates in circulation | direct issuance count is ~0 |
| H3 | The exposure is concentrated in intermediates, not roots | roots dominate the count |
| H4 | The same weakness is present in SSH keys, JWT/OAuth signing keys and TLS chains | audits find ~nothing |

This repo is set up to *disprove* those claims, not to confirm them. If the data
says the risk is small, that is the finding.

## Repository layout

```
ca-analysis/          Certificate Authority exposure
  ca_inventory.py       parse curl's CA bundle -> key algorithm / size / validity
  ct_volume.py          resolve each CA to crt.sh, count unexpired issued certs
                            + walk one level into its child CAs
  summarize.py          fold the two JSONs into reports/summary.md
  data/                 committed snapshots: inventory + CT volume
  reports/              generated markdown tables
  ci/github-workflow.yml  ready-to-enable scheduled Action (see Scheduling)

surface/              Everything else RSA-2048 protects
  SURFACE.md            dependency map: TLS, DNSSEC, DKIM, OIDC, code signing...
  HYGIENE.md            the 10-minute personal hygiene pass, verified
  audit_dnssec.py       DNSKEY algorithm and key size for root + TLDs
  audit_dkim.py         DKIM public keys (RSA size, SHA-1 hashing)
  audit_oidc.py         IdP signing keys from OIDC discovery + JWKS
  audit_fleet.py        served TLS chains for the top N domains
  audit_github_keys.py  published SSH keys for a GitHub account + local reuse
  summarize.py          fold the four JSONs into reports/surface.md

credential-audit/     Your own keys and tokens
  audit_ssh.py          private keys, authorized_keys, known_hosts, sshd_config
  audit_jwt.py          JWT algorithms and signing-key sizes (JWKS / PEM)
  audit_oauth.py        opaque + JWT bearer tokens, OIDC provider metadata
  audit_x509.py         live TLS chains, every link in the chain

site/                  the findings site
  references.json       every external claim, with what it informs
  build.py              renders the pages from the data and the markdown

scripts/refresh.sh    inventory + measure what is due + summarise + commit
reports/              cross-cutting generated reports
```

## Quick start

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

# 1. what does curl trust, and which of it is RSA-2048?
cd ca-analysis
python ca_inventory.py --source curl

# 2. how much is still valid behind those CAs? (slow: crt.sh is a free service)
python ct_volume.py --limit 5 --md reports/ct_volume.md

# 3. the same question for credentials
cd ../credential-audit
python audit_ssh.py --path ~/.ssh --path /etc/ssh --sshd-config /etc/ssh/sshd_config
python audit_x509.py --host example.com --host github.com
python audit_jwt.py --token "$TOKEN" --jwks https://issuer.example.com/jwks
python audit_oauth.py --issuer https://issuer.example.com
```

All scripts print human-readable output by default, `--json` for machine output,
and exit non-zero when something at or above `--fail-on` (default `high`) is found.

## How the CA measurement works

1. **Inventory.** Every certificate in curl's bundle (`https://curl.se/ca/cacert.pem`)
   is parsed: subject, key algorithm, key size, validity, signature hash.
2. **Resolve.** crt.sh has no "certs issued by this CA" API, so each CA is mapped to
   its crt.sh CA ID by searching for its name, reading the CA ID that crt.sh assigns
   to the certificate itself, and then **verifying** that the CA page's subject DN,
   key algorithm and key size match the local certificate. Unverified matches are
   reported as `unresolved`, not silently accepted.
3. **Count.** crt.sh's Population table gives unexpired / expired / total certificate
   counts for that CA as issuer. Roots issue intermediates rather than leaves, so the
   script then walks one level down: it reads the CA's **Child CAs** and adds each
   child's unexpired count. `subtree = direct + Σ(children)`. Expired certificates are
   excluded at both levels: an attacker gains nothing from a certificate no client
   will accept.

Details and limits: [METHODOLOGY.md](METHODOLOGY.md). The remaining caveat is depth:
the subtree is walked one level (root → its child CAs), so numbers for roots with
deeper trees are lower bounds.

## First snapshot (2026-11-30)

Measured from `https://curl.se/ca/cacert.pem` (bundle `427c064216761a1e…`, since replaced: the bundle went to 113 certificates on 3 December, dropping five RSA-4096 roots):

- **113** unique CA certificates today: **20 RSA-2048**, 54 RSA-4096, 39 EC
- **18 of 20** RSA-2048 roots resolved and verified against crt.sh
- **608** certificates signed directly by those roots
- **14,328,896** unexpired certificates reachable through them one level down, the
  intermediates do the issuing, and that is where the exposure is

Top exposure: Amazon Root CA 1 → 13,739,317 (via 35 child CAs, led by Amazon RSA 2048
M01 at 6.68M and M04 at 6.59M); DigiCert Global Root G2 → 433,172; Starfield Root CA G2
→ 114,429; GlobalSign → 34,516. Three roots have more child CAs than `--max-children`
allows (GlobalSign has 196), so their subtree figures are lower bounds and are flagged
`children_truncated`.

Two roots (`SECOM RootCA2`, `NetLock Arany`) had no crt.sh CA record that matched their
key, and are reported as unresolved rather than guessed.

At the endpoint level the hypothesis bites immediately: `www.paypal.com` serves an
RSA-2048 leaf under an RSA-2048 intermediate, and Google's OIDC provider signs `RS256`
ID tokens with RSA-2048 keys.

Full tables: [reports/summary.md](reports/summary.md) and
[ca-analysis/reports/ct_volume.md](ca-analysis/reports/ct_volume.md).

## Beyond certificates: the rest of the surface

Certificates are one dependency. The full map is in [surface/SURFACE.md](surface/SURFACE.md);
the measured rows, run on 2026-11-30:

- **DNSSEC**: the root zone's KSK *and* ZSK are `RSASHA256-2048`. **12 of 23 zones**
  measured (root + 22 TLDs) rest on RSA ≤2048, and `org`, `info`, `io`, `de`, `eu`,
  `jp`, `ru`, `cn` still publish **RSA-1024 ZSKs**. Forge the root KSK and you can
  re-sign the delegation for an entire TLD, no CA, no certificate, no browser warning.
- **DKIM**: every key found is RSA ≤2048: 11 records at RSA-1024, 8 at RSA-2048
  (19/19 records across 8/20 probed domains). Forged mail passes DMARC for that domain.
- **OIDC/JWT**: **9 of 12** readable identity providers sign ID tokens with RSA-2048
  (Google, Microsoft, Apple, GitLab, OneLogin, Slack, Zoom, Atlassian, Dropbox).
  Salesforce, JumpCloud and LinkedIn run RSA-4096, which shows the migration is a
  configuration change rather than a rebuild.
- **TLS fleet**: 114 of 193 reachable top-300 domains (59.1%) serve a chain containing
  RSA-2048; 79 of those sit at an intermediate, not the leaf.

Full tables: [reports/surface.md](reports/surface.md).

## Scheduling

The measurement is incremental, so a run measures only what is stale:

```bash
CA_LIMIT=8 scripts/refresh.sh      # inventory + up to 8 stale CAs + summarise + commit
```

Every 3 days is the intended cadence: 20 affected CAs, 8 per run, covering the whole
bundle in about a week while never re-querying anything measured in the last 72 hours.
Both workflows live in `.github/workflows/` and pin every action to a commit SHA. The
automation token used to maintain this repository has no `workflow` scope, so changes to
those files have to be committed by the repository owner.

## Site

`site/build.py` renders the findings site from the committed JSON plus the repo's
markdown. It is published to
**https://ai-anant.github.io/what-if-classic-ciphers-broke/** by
`.github/workflows/pages.yml`, which runs on pushes that touch `site/`, the data, the
reports or the markdown, and on `workflow_run` completion of **CA analysis**, because a
push made with `GITHUB_TOKEN` does not trigger other workflows.

```bash
python site/build.py && python site/check_links.py site/dist   # build + link gate
```

The build also runs `site/style.py`, which fails on the constructions the writing guide
bans: em dashes, manufactured contrasts, American spelling outside quotations. Run it on
its own to see the rule text:

```bash
python site/style.py            # site copy plus the docs
python site/style.py README.md  # one file
```

If Pages ever falls back to branch mode, the deploy job fails with **0 steps** and no
error log. Fix it explicitly before re-running:

```bash
curl -s -X PUT -H "Authorization: token $GITHUB_TOKEN" \
  https://api.github.com/repos/ai-anant/what-if-classic-ciphers-broke/pages \
  -d '{"build_type":"workflow"}'   # expect 204, then GET /pages -> build_type: workflow
```

## What this repo is not

- Not a claim that RSA-2048 is broken. It is not.
- Not a scanner of anyone's private infrastructure.
- Not a vulnerability disclosure. Every input is public: the Mozilla/curl CA bundle,
  Certificate Transparency logs, and endpoints you point it at.

## License

MIT.
