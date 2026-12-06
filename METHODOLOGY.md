# Methodology

Everything here is reproducible from public data. The scripts are the specification;
this document explains the choices and, more importantly, the limits.

---

## 1. Trust store

**Source.** `https://curl.se/ca/cacert.pem` [[R21]](references.html#r21), the bundle curl actually ships, derived
from Mozilla's root program. `--bundle PATH` measures a local store instead
(`/etc/ssl/certs/ca-certificates.crt` on Debian-like systems).

**Recorded per run.** Bundle SHA-256, fetch time, unique certificate count, key size
distribution. The bundle hash makes every number attributable to an exact input.

**Deduplication.** Certificates are deduplicated by SHA-256. A bundle can carry the
same CA twice with different cross-signatures; counting both would inflate H1.

**Roles.** `root` if subject == issuer (self-signed): otherwise `intermediate`. The
curl bundle contains only roots today; the intermediate path exists because other
bundles do not.

---

## 1a. Scope now covers two key families

The hypothesis widened after the December 2026 advisory, which read as pointing at 256-bit
elliptic curves rather than RSA. The CA inventory records every algorithm and size in the
bundle, so the RSA and EC populations come from one pass. Two gaps are stated rather than
papered over: issuance behind EC roots has not been measured with crt.sh, and the EC figures for
served chains are chain-level counts, not per-CA totals. The RSA column is the only one with a
subtree measurement behind it.

## 2. Certificate Transparency counts

### Why crt.sh

It is the only free, public, queryable interface to the CT logs with aggregate counts
per issuing CA. The alternative is running your own CT mirror; that is out of scope
for v1.

### The mapping problem

crt.sh has no "certificates issued by CA X" API. The parameter that filters by issuer,
`iCAID`, requires knowing the numeric CA ID first. The resolution path is:

1. `?CN=<common name>&output=json` → certificate IDs of certificates bearing that name.
2. `?id=<cert id>` → the page prints `Subject: (CA ID: N)` when the certificate is
   itself registered as a CA.
3. Also mined from step 1: rows whose `issuer_name` equals our subject DN carry
   `issuer_ca_id`, that is the CA record for the issuer.
4. `?caid=N` → subject DN, public key algorithm, key size, and the **Population**
   table (unexpired / expired / total certificates issued by this CA).

**Verification is mandatory.** Before a count is accepted, the CA page's subject
(CN, O) and public key algorithm + size must match the local certificate. Mismatches
are not retried into submission: the CA is recorded as `unresolved` with the evidence
URLs. This matters because CNs are not unique across CAs and a silent mismatch would
poison the dataset.

### What the count means

`Population → Certificates → Unexpired` is the number of unexpired certificates for
which **this CA is the issuer**. It includes precertificates separately.

This is **direct issuance**: certificates the CA signed itself. For a root that is
mostly intermediates, not leaves, so the direct number alone understates everything
that hangs below it. The script therefore also walks the tree one level down.

### The subtree pass

A root does not issue end-entity certificates; it issues intermediates, and the
intermediates issue the leaves. crt.sh's CA page lists the CA's **Child CAs**, so for
every measured CA the script fetches each child's Population table and sums them:

```
subtree = direct + Σ(unexpired certificates issued by each child CA)
```

- One level deep: root → child CA. Grandchildren (root → intermediate → sub-CA) are
  not walked, so the subtree figure is still a lower bound.
- Capped by `--max-children` (default 40) and flagged as `children_truncated` when the
  cap bites.
- This is where the real numbers live. Amazon Root CA 1 signs 40 certificates directly;
  one of its children, Amazon RSA 2048 M01, issues 6.6 million unexpired certificates.

### Exclusions

- **Expired certificates are excluded everywhere**, at both levels. They have no
  attacker value: no current client accepts them.
- **Precertificates are counted separately and not added.** crt.sh logs both the
  precertificate and the final certificate, so summing them double counts. Amazon RSA
  2048 M01 shows 6.7M unexpired certificates and 61.5M unexpired precertificates, the
  precerts are log noise, not extra certificates.
- **Revoked certificates are not excluded.** crt.sh does not expose revocation status in
  the aggregate view. This over-counts. That is the right direction to be wrong in when
  the question is "how much is out there", but it should be stated.

---

## 3. Fair use of crt.sh

crt.sh is a free service run by Sectigo for the community, and it is slow and flaky
under load. The client therefore:

- sends one request at a time (`--delay`, default 2s between requests);
- retries 404/429/5xx and timeouts with backoff (crt.sh returns 502 and 404 for the
  same query at random);
- caches every response on disk for 48h;
- is **incremental**: each run measures only CAs whose stored result is older than
  `--max-age-hours` (default 72), so a three-day cadence rotates through the bundle
  without re-querying anything.

A full pass over ~20 affected CAs takes tens of minutes. The GitHub Action uses
`--limit` and `--budget-minutes`, checked between CAs, so a run stops near the job budget
rather than inside it; coverage completes over several runs and is visible as `measured X/Y`
in the report.

---

## 4. Credential audits

These analyse material you supply, they do not discover it on the internet.

| script | input | what it establishes |
|--------|-------|---------------------|
| `audit_ssh.py` | key files, `authorized_keys`, `known_hosts`, `sshd_config` | key type and size without needing passphrases; SHA-1 `ssh-rsa` and weak KEX/ciphers |
| `audit_jwt.py` | token, plus `--jwks`/`--key` | algorithm family and the verifier's actual key size |
| `audit_oauth.py` | token, issuer, secret | opaque-token semantics via RFC 7662 introspection; provider signing algorithms and JWKS sizes; client-secret strength |
| `audit_x509.py` | `host:port` list | every certificate in the served chain, including the leaf |

**Key sizes are not derivable from a JWT alone.** A `RS256` token says "RSA with
SHA-256", not "2048 bits". Without `--jwks` or `--key` the script reports `medium`
rather than guessing. Same for opaque OAuth tokens: without introspection the script
says so.

**No verification is performed.** These scripts decode and measure; they do not
validate signatures, and a token that fails these checks may still be perfectly valid
for its issuer.

---

## 5. Threats to validity

| threat | effect | mitigation |
|--------|--------|-----------|
| CT log lag | new issuance undercounted by minutes to hours | 3-day cadence; counts are snapshots with timestamps |
| Roots issue few leaves | root counts understate subtree | H3; endpoint audit for leaf-level truth |
| Revocation ignored | slight over-count | stated; no cheap public aggregate exists |
| crt.sh instability | some CAs `unresolved` per run | retries, cache, incremental rotation, evidence URLs kept |
| Names are not unique | wrong CA matched | subject + key algorithm + key size verified before accepting |
| Bundle churn | counts jump between runs | bundle SHA-256 recorded; history committed; stored results for CAs removed from the bundle are pruned each run (curl.se went 118 → 113 certificates on 2026-12-03) |

---

## 6. Reproducing a number

Every claim in a report can be traced:

```
reports/ct_volume.md  ->  data/ct_volume.json  ->  evidence[]  ->  https://crt.sh/...
                                          \->  data/ca_inventory.json -> bundle sha256
```

If a count looks wrong, open the evidence URL. That is the whole audit trail.
