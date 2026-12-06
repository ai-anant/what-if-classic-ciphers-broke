# CA analysis

Two questions, two scripts.

1. **Which CAs in curl's trust store use RSA ≤2048?** → `ca_inventory.py`
2. **How many unexpired certificates do those CAs still have in circulation?** → `ct_volume.py`

Expired certificates are never counted. An attacker gains nothing from a certificate
no client will accept.

## Run it

```bash
cd ca-analysis
python ca_inventory.py --source curl          # writes data/ca_inventory.json
python ct_volume.py --limit 5                 # writes data/ct_volume.json + reports/ct_volume.md
python summarize.py                           # writes reports/summary.md
```

Or run the whole cycle (inventory → measure what is due → summarise → commit):

```bash
CA_LIMIT=8 ../scripts/refresh.sh
```

`--source curl` fetches `https://curl.se/ca/cacert.pem` (what curl ships).
Use `--bundle /path/to/store.pem` to measure a different trust store, or
`--source local` for `/etc/ssl/certs/ca-certificates.crt`.

## ca_inventory.py

Parses every certificate in the bundle and records subject, issuer, role (root vs
intermediate): key algorithm, key size, validity, SHA-256 fingerprint and signature
hash. Flags `affected: true` when the key is RSA at or below `--threshold` (default
2048). Deduplicates by fingerprint so cross-signed copies are not double counted.

Output is the input for the second script.

## ct_volume.py

Resolves each affected CA to its crt.sh CA ID and reads the unexpired certificate
count for that CA as issuer.

Resolution is verified, not assumed: the CA page's subject DN, key algorithm and key
size must match the local certificate before a count is accepted. Anything that does
not verify is written as `unresolved` with the evidence URLs.

Designed for a free, slow, unreliable public service:

| flag | default | purpose |
|------|---------|---------|
| `--limit` | 0 (all due) | cap work per run; the rest continues next run |
| `--max-age-hours` | 72 | skip CAs measured more recently than this |
| `--budget-minutes` | 0 (off) | stop cleanly before a CI job timeout, keeping what was measured |
| `--max-children` | 40 | cap child CAs walked per CA |
| `--no-subtree` | off | measure only what the CA signed itself |
| `--recheck` | off | re-process every CA but reuse the HTTP cache |
| `--refresh` | off | ignore cache and stored results |
| `--delay` | 2.0s | spacing between crt.sh requests |
| `--timeout` | 120s | per-request timeout |
| `--retries` | 4 | retries on 404/429/5xx/timeouts |
| `--all` | off | measure every CA, not only RSA ≤ threshold ones |

Every result carries `evidence: [urls...]` and `checked_at`. If a number looks wrong,
open the URLs.

## Reading the output

```
data/ca_inventory.json   counts + one record per CA (affected sorted first)
data/ct_volume.json      per-CA: status, caid, unexpired/expired/total, evidence
reports/ct_volume.md     table sorted by unexpired certificates
```

**The count is direct issuance.** `Population → Certificates → Unexpired` on the CA
page counts certificates whose issuer is that CA. For a root this is a lower bound on
subtree exposure, see H3 in [HYPOTHESIS.md](../HYPOTHESIS.md).

## Verified behaviour

On the curl bundle (2026-11-30): 118 unique certificates, 20 with RSA-2048, 59 with
RSA-4096, 39 EC. Amazon Root CA 1 resolves to crt.sh CA ID 9323 with 40 certificates
signed directly and **13,739,317** reachable through its 35 child CAs. 18 of 20 roots
verified; 2 had no matching crt.sh CA record and stay unresolved.

## Failure modes

- `unresolved`, crt.sh has no CA record that matches this certificate, or the name
  search timed out after all retries. Not an error in the data; an absence of evidence.
- `error`, request-level failure; the entry keeps the last error text.
- A run can leave some CAs unmeasured. `due this run` and `measured X/Y` in the output
  tell you exactly what happened.
