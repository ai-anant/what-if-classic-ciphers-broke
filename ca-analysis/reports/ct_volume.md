# Unexpired certificates behind RSA ≤2048 CAs

Generated 2026-12-13T21:13:42+00:00 · source bundle `e356a5219f234da6…` · 17/20 CAs measured

`direct` = certificates the CA signed itself (for a root: mostly intermediates).
A CA whose child fetches failed is retried on the next run, and its subtree is a floor.
`subtree` = direct + everything its child CAs signed (one level down).

| CA | key | CA ID | child CAs | direct | via child CAs | subtree | expired |
|----|-----|-------|----------:|-------:|--------------:|--------:|--------:|
| C=US, O=Amazon, CN=Amazon Root CA 1 | RSA-2048 | [9323](https://crt.sh/?caid=9323) | 35 | 40 | 13,804,414 | 13,804,454 | 7 |
| C=US, O=DigiCert Inc, OU=www.digicert.com, CN=DigiCert Global Root G2 | RSA-2048 | [5885](https://crt.sh/?caid=5885) | 40 | 89 | 422,854 | 422,943 | 20 |
| C=US, ST=Arizona, L=Scottsdale, O=Starfield Technologies, Inc., CN=Starfield Root Certificate Authority - G2 | RSA-2048 | [796](https://crt.sh/?caid=796) | 7 | 10 | 114,419 | 114,429 | 2 |
| OU=GlobalSign Root CA - R3, O=GlobalSign, CN=GlobalSign | RSA-2048 | [874](https://crt.sh/?caid=874) | 40 | 107 | 19,041 | 19,148 | 119 |
| C=PL, O=Unizeto Technologies S.A., OU=Certum Certification Authority, CN=Certum Trusted Network CA | RSA-2048 | [367](https://crt.sh/?caid=367) | 37 | 36 | 3,065 | 3,101 | 16 |
| C=IN, OU=emSign PKI, O=eMudhra Technologies Limited, CN=emSign Root CA - G1 | RSA-2048 | [96590](https://crt.sh/?caid=96590) | 10 | 11 | 1,708 | 1,719 | 2 |
| C=HU, L=Budapest, O=Microsec Ltd., CN=Microsec e-Szigno Root CA 2009, emailAddress=info@e-szigno.hu | RSA-2048 | [778](https://crt.sh/?caid=778) | 32 | 66 | 1,572 | 1,638 | 791 |
| C=CH, O=WISeKey, OU=OISTE Foundation Endorsed, CN=OISTE WISeKey Global Root GB CA | RSA-2048 | [14559](https://crt.sh/?caid=14559) | 15 | 14 | 1,028 | 1,042 | 5 |
| C=DE, O=D-Trust GmbH, CN=D-TRUST Root Class 3 CA 2 EV 2009 | RSA-2048 | [915](https://crt.sh/?caid=915) | 5 | 8 | 400 | 408 | 0 |
| C=DE, O=T-Systems Enterprise Services GmbH, OU=T-Systems Trust Center, CN=T-TeleSec GlobalRoot Class 2 | RSA-2048 | [6068](https://crt.sh/?caid=6068) | 28 | 26 | 319 | 345 | 12 |
| C=US, ST=Arizona, L=Scottsdale, O=Starfield Technologies, Inc., CN=Starfield Services Root Certificate Authority - G2 | RSA-2048 | [953](https://crt.sh/?caid=953) | 8 | 14 | 153 | 167 | 13 |
| C=US, O=DigiCert Inc, OU=www.digicert.com, CN=DigiCert Assured ID Root G2 | RSA-2048 | [5651](https://crt.sh/?caid=5651) | 40 | 153 | 0 | 153 | 11 |
| C=DE, O=T-Systems Enterprise Services GmbH, OU=T-Systems Trust Center, CN=T-TeleSec GlobalRoot Class 3 | RSA-2048 | [814](https://crt.sh/?caid=814) | 8 | 7 | 28 | 35 | 10 |
| C=TW, O=TAIWAN-CA, OU=Root CA, CN=TWCA Root Certification Authority | RSA-2048 | [1240](https://crt.sh/?caid=1240) | 8 | 3 | 10 | 13 | 8 |
| C=TR, L=Gebze - Kocaeli, O=Turkiye Bilimsel ve Teknolojik Arastirma Kurumu - TUBITAK, OU=Kamu Sertifikasyon Merkezi - Kamu SM, CN=TUBITAK Kamu SM SSL Kok Sertifikasi - Surum 1 | RSA-2048 | [30475](https://crt.sh/?caid=30475) | 3 | 3 | 9 | 12 | 3 |
| C=PL, O=Krajowa Izba Rozliczeniowa S.A., CN=SZAFIR ROOT CA2 | RSA-2048 | [14976](https://crt.sh/?caid=14976) | 6 | 7 | 2 | 9 | 3 |
| C=US, ST=Arizona, L=Scottsdale, O=GoDaddy.com, Inc., CN=Go Daddy Root Certificate Authority - G2 | RSA-2048 | [4389](https://crt.sh/?caid=4389) | 0 | 0 | 0 | 0 | 0 |

**Direct issuance: 594 unexpired certificates.**
**Including child CAs one level down: 14,369,616 unexpired certificates.**
