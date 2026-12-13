# First-snapshot summary

Generated 2026-12-13 21:13 UTC from `https://curl.se/ca/cacert.pem` (bundle `e356a5219f234da6…`).

## What curl trusts

- 113 unique CA certificates (113 roots, 0 intermediates)
- RSA-2048 or smaller: **20**
- RSA key sizes: {'2048': 20, '4096': 54}
- EC certificates: 39

## What is still valid behind the RSA ≤2048 CAs

- CAs measured: **17/20** (+3 unresolved)
- Subtree walk completed for **17/17** measured CAs
- Certificates signed *directly* by those CAs: **594**
- Certificates signed by their child CAs (the issuing intermediates): **14,369,022**
- **Total unexpired certificates reachable through those roots (one level down): 14,369,616**
- Expired certificates behind the same CAs (excluded): 1,022
- 31 child CA fetches failed during this pass; those subtrees are floors and are retried within 12 hours.

Roots do not issue end-entity certificates; they issue intermediates, and the
intermediates issue the leaves. The `subtree` column is the number that matters:
every leaf under a child CA is forgeable when the root key falls.
> 3 CA(s) had more children than `--max-children` allowed; their subtree is a lower bound.

| CA | key | crt.sh CA | child CAs | direct | subtree |
|----|-----|-----------|----------:|-------:|--------:|
| C=US, O=Amazon, CN=Amazon Root CA 1 | RSA-2048 | [9323](https://crt.sh/?caid=9323) | 35 | 40 | 13,804,454 |
| C=US, O=DigiCert Inc, OU=www.digicert.com, CN=DigiCert Global Root G2 | RSA-2048 | [5885](https://crt.sh/?caid=5885) | 89 | 89 | 422,943 |
| C=US, ST=Arizona, L=Scottsdale, O=Starfield Technologies, Inc., CN=Starfield Root Certificate Authority - G2 | RSA-2048 | [796](https://crt.sh/?caid=796) | 7 | 10 | 114,429 |
| OU=GlobalSign Root CA - R3, O=GlobalSign, CN=GlobalSign | RSA-2048 | [874](https://crt.sh/?caid=874) | 196 | 107 | 19,148 |
| C=PL, O=Unizeto Technologies S.A., OU=Certum Certification Authority, CN=Certum Trusted Network CA | RSA-2048 | [367](https://crt.sh/?caid=367) | 37 | 36 | 3,101 |
| C=IN, OU=emSign PKI, O=eMudhra Technologies Limited, CN=emSign Root CA - G1 | RSA-2048 | [96590](https://crt.sh/?caid=96590) | 10 | 11 | 1,719 |
| C=HU, L=Budapest, O=Microsec Ltd., CN=Microsec e-Szigno Root CA 2009, emailAddress=info@e-szigno.hu | RSA-2048 | [778](https://crt.sh/?caid=778) | 32 | 66 | 1,638 |
| C=CH, O=WISeKey, OU=OISTE Foundation Endorsed, CN=OISTE WISeKey Global Root GB CA | RSA-2048 | [14559](https://crt.sh/?caid=14559) | 15 | 14 | 1,042 |
| C=DE, O=D-Trust GmbH, CN=D-TRUST Root Class 3 CA 2 EV 2009 | RSA-2048 | [915](https://crt.sh/?caid=915) | 5 | 8 | 408 |
| C=DE, O=T-Systems Enterprise Services GmbH, OU=T-Systems Trust Center, CN=T-TeleSec GlobalRoot Class 2 | RSA-2048 | [6068](https://crt.sh/?caid=6068) | 28 | 26 | 345 |
| C=US, ST=Arizona, L=Scottsdale, O=Starfield Technologies, Inc., CN=Starfield Services Root Certificate Authority - G2 | RSA-2048 | [953](https://crt.sh/?caid=953) | 8 | 14 | 167 |
| C=US, O=DigiCert Inc, OU=www.digicert.com, CN=DigiCert Assured ID Root G2 | RSA-2048 | [5651](https://crt.sh/?caid=5651) | 160 | 153 | 153 |
| C=DE, O=T-Systems Enterprise Services GmbH, OU=T-Systems Trust Center, CN=T-TeleSec GlobalRoot Class 3 | RSA-2048 | [814](https://crt.sh/?caid=814) | 8 | 7 | 35 |
| C=TW, O=TAIWAN-CA, OU=Root CA, CN=TWCA Root Certification Authority | RSA-2048 | [1240](https://crt.sh/?caid=1240) | 8 | 3 | 13 |
| C=TR, L=Gebze - Kocaeli, O=Turkiye Bilimsel ve Teknolojik Arastirma Kurumu - TUBITAK, OU=Kamu Sertifikasyon Merkezi - Kamu SM, CN=TUBITAK Kamu SM SSL Kok Sertifikasi - Surum 1 | RSA-2048 | [30475](https://crt.sh/?caid=30475) | 3 | 3 | 12 |
| C=PL, O=Krajowa Izba Rozliczeniowa S.A., CN=SZAFIR ROOT CA2 | RSA-2048 | [14976](https://crt.sh/?caid=14976) | 6 | 7 | 9 |
| C=US, ST=Arizona, L=Scottsdale, O=GoDaddy.com, Inc., CN=Go Daddy Root Certificate Authority - G2 | RSA-2048 | [4389](https://crt.sh/?caid=4389) | 0 | 0 | 0 |

### Unresolved (3)

- C=DE, O=D-Trust GmbH, CN=D-TRUST Root Class 3 CA 2 2009 — CA page did not match the local certificate
- C=JP, O=SECOM Trust Systems CO.,LTD., OU=Security Communication RootCA2 — OU search failed: HTTP 502
- C=HU, L=Budapest, O=NetLock Kft., OU=Tanúsítványkiadók (Certification Services), CN=NetLock Arany (Class Gold) Főtanúsítvány — CA page did not match the local certificate

Per-CA detail with evidence URLs: [ct_volume.md](ct_volume.md).
Method and limits: [METHODOLOGY.md](../METHODOLOGY.md).
