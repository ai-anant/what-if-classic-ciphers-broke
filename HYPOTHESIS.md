# Hypothesis

The premise has widened. We no longer assume that one primitive falls. The question is what
breaks when **classical public-key cryptography is forgeable**, and that splits into three
scenarios worth planning against separately.

## The scenarios

| id | what is broken | what it takes |
|----|----------------|---------------|
| **S1** | RSA-2048 | a factoring advance, published or not |
| **S2** | 256-bit elliptic curves: P-256, X25519, Ed25519 | an elliptic-curve discrete-log advance at that size |
| **S3** | all classical public-key cryptography, factoring and elliptic curves at any deployed size | both of the above, or a quantum machine |

S2 is no longer a reading of an advisory. On 30 December 2026 the US government (ODNI, ONCD,
NSA, CISA and NIST) said that mathematical discoveries by frontier labs pose a risk to some
traditional public-key cryptography, and named prime-field elliptic curves other than P-384
and P-521, including P-256 and Ed25519, for accelerated migration [[R34]](references.html#r34).
NIST's transition page the same day deprecated every curve below 384 bits and disallowed them
after 31 December 2027 [[R33]](references.html#r33). S3 is included because a migration
plan that survives S1 and S2 and collapses under S3 is not a plan, it is a delay.

The three scenarios share one property that matters for measurement: each is falsifiable, and
each has a different set of affected keys.

## S2 already has a date, and it did not come from a break

Chrome announced on 3 December 2026 that from 15 March 2027 it intends to stop trusting CA keys
that use ECDSA P-256 (secp256r1), with a full-page interstitial for sites that still chain to one
[[R23]](references.html#r23). That is a trust-store decision, not a cryptanalytic result, and it is the first entry in
this repository that puts a date on scenario 2.

Two things follow for the hypothesis. A scenario can arrive by policy before it arrives by
mathematics, so "has anyone broken it" is the wrong only question to ask of a key. And the three
P-256 roots in curl's bundle, Amazon Root CA 3, GlobalSign ECC Root CA R4 and e-Szigno Root CA,
carry that dated consequence while the P-384 roots do not.

## What the labs said, and what it does not say

On 5 December 2026 OpenAI and Anthropic published a joint statement [[R29]](references.html#r29).
Researchers at both, while testing unreleased models, found weaknesses in some of the cryptography
that protects the internet. The weaknesses are in the underlying mathematics, they say, and have
always existed. They do not affect the NIST post-quantum standards, are not an immediate threat to
the public, and the labs are not publishing the methods or the discovery timelines.

Mozilla's statement of 3 December says the same thing from the outside: the nature of the
discoveries was not disclosed to it, and it understands there has been a substantial advance in
classical cryptanalysis of at least one widely deployed public-key system.

That is why this page does not name a broken primitive. The three scenarios are the possible shapes
of an advance nobody has described, and the measurements say what each shape would reach today.

## What the failure buys

S1 and S2 name which algorithm is forgeable. They do not say what the advance yields, and the
consequences differ.

| what the advance yields | RSA-2048 impact | 256-bit EC impact | what it changes on this site |
|-------------------------|-----------------|-------------------|------------------------------|
| signature forgery only | forged certificates, tokens, SSH logins; previously encrypted data stays safe | same | the subject and code-signing rows; nothing about stored ciphertext |
| private-key recovery | the above, plus decryption of anything ever encrypted to that key | same | every row, including old backups and recorded sessions |
| key-agreement recovery only | not a natural RSA break | recorded ECDH sessions decryptable; no identities forged | harvest-now-decrypt-later only; certificate rows unaffected |
| implementation flaw, not mathematics | one product, one version | one product, one version | out of scope for the scenario tables; this is an ordinary vulnerability |

Where a row in this repository says "forgeable", it assumes a signature forgery. An advance that
only recovers ECDH shared secrets would expose recorded traffic and no certificate, which is a
different page of consequences from the one S2 usually implies.

## H1. Both key families protect most of the trust store

**Claim.** RSA and elliptic-curve keys each dominate a large share of the certificates a client
trusts, so neither can be dismissed as legacy.

**Measurement.** `ca-analysis/ca_inventory.py` on curl's bundle: algorithm and size per
certificate.

**Falsified if.** One family is a rounding error, below 5% of the store.

**Status.** Of 113 certificates, 74 are RSA (20 at 2048 bits, 54 at 4096) and 39 are EC (35
P-384, 3 P-256, 1 P-521). Neither family is marginal. S1 and S2 each touch a third to two thirds
of the store.

## H2. Both families still have live material in circulation

**Claim.** The exposure is not historical. Both key families are in active use in served chains
and in signed DNS zones.

**Measurement.** `ct_volume.py` counts unexpired issuance behind RSA roots; `audit_fleet.py`
records the key type of every certificate in a served chain; `audit_dnssec.py` records the
algorithm of every zone's keys.

**Falsified if.** Either family appears only in expired or unused material.

**Status.** {{subtree_total}} unexpired certificates sit behind RSA-2048 roots. In a top-300 sample,
86 of 191 reachable hosts serve a chain containing an EC key and 115 a chain containing RSA.
Nine of 23 DNS zones are signed with ECDSA, twelve with RSA.

## H3. Exposure concentrates in the intermediate layer, for both families

**Claim.** Roots sign intermediates rather than leaves, so counting what a root signs directly
understates exposure. The same is true of an EC root.

**Measurement.** `ct_volume.py` walks one level into each CA's child CAs.

**Falsified if.** The subtree to direct ratio is close to 1.

**Status.** Measured for RSA: Amazon Root CA 1 signs 40 certificates directly and carries
13,739,317 through its children. The equivalent walk for EC roots is not yet done, and the EC
figures on this site are chain-level rather than issuance-level. That is a stated gap, not a
finding.

## H4. The dependency sits outside the certificate system

**Claim.** The same two families protect DNS, mail, identity tokens and SSH, so a break in either
lands in places a certificate inventory will not show.

**Measurement.** The surface scripts, each against live data.

**Falsified if.** Those surfaces turn out to be algorithm-agnostic or unused.

**Status.** All twelve readable identity providers sign with RSA and none with EC. Every DKIM
record found is RSA. Nine DNS zones are ECDSA. SSH defaults to Ed25519, which is S2, not S1.
The dependency is not one primitive in one place.

## Scenario matrix

Which surface breaks in which scenario. "Both" means the surface carries keys from both families
and is exposed either way.

| surface | S1: RSA-2048 | S2: 256-bit EC | S3: all classical |
|---------|--------------|----------------|-------------------|
| Public TLS chains | breaks RSA chains | breaks EC chains | breaks |
| CA issuance | 20 of 113 roots | 3 of 113 roots (P-256) | breaks |
| DNSSEC | 12 of 23 zones | 9 of 23 zones | breaks |
| OIDC and JWT | 12 of 12 readable issuers | none measured | breaks |
| DKIM | 19 of 19 records | none measured | breaks |
| SSH authentication | RSA keys in use | Ed25519 keys, the default | breaks |
| Code signing | RSA-signed artefacts | EC-signed artefacts | breaks |
| Firmware | RSA signing keys | EC signing keys | breaks |

## One scenario flip to watch

The DNS root is signed with RSA today, which puts it in S1. Under ICANN's February 2026 proposal
its next key will be ECDSA P-256, with generation scheduled for 30 April 2027 and the RSA key
retired in 2029. If that happens, the root moves from S1 to S2. Measuring which scenario a system
is in has an expiry date, which is why this site dates its registers.

## What would change the conclusion

- A published factorisation, a published elliptic-curve result, a reproducible demonstration, or
  an advisory that cites one. A claim circulated on social media is not a finding, however
  urgent it reads, and a migration plan should not move on it.
- A CRQC timeline measured in decades rather than years, which would make all three scenarios
  true but unhurried.
- Standardised migration with hybrid certificates deployed at the root and intermediate layers,
  which would shrink the counts without anyone acting.
- Evidence that clients already reject classical chains, which would make the unexpired counts
  overstate what is reachable.

## Scoring

Every report states, per CA and per credential, one of:

| verdict | meaning |
|---------|---------|
| `critical` | broken today, independent of any scenario: DSA-1024, SHA-1, `alg=none` |
| `high` | forgeable in the scenario under discussion |
| `medium` | depends on configuration, or on data we could not obtain |
| `low` | hygiene issue that compounds the above |
| `ok` | survives the scenario |

A verdict is only meaningful with its scenario attached. The same 2048-bit RSA key is `high`
under S1, `ok` under S2 and `high` under S3. This site labels which it means.
