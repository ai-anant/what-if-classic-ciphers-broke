# Unexpired certificates behind RSA ≤2048 CAs

Generated 2026-12-06T22:16:53+00:00 · source bundle `e356a5219f234da6…` · 18/20 CAs measured

`direct` = certificates the CA signed itself (for a root: mostly intermediates).
A CA whose child fetches failed is retried on the next run, and its subtree is a floor.
`subtree` = direct + everything its child CAs signed (one level down).

| CA | key | CA ID | child CAs | direct | via child CAs | subtree | expired |
|----|-----|-------|----------:|-------:|--------------:|--------:|--------:|
| C=US, O=Amazon, CN=Amazon Root CA 1 | RSA-2048 | [9323](https://crt.sh/?caid=9323) | 35 | 40 | 12,893,695 | 12,893,735 | 7 |
| C=US, ST=Arizona, L=Scottsdale, O=GoDaddy.com, Inc., CN=Go Daddy Root Certificate Authority - G2 | RSA-2048 | [903](https://crt.sh/?caid=903) | 5 | 6 | 4,991,507 | 4,991,513 | 2 |
| C=US, O=DigiCert Inc, OU=www.digicert.com, CN=DigiCert Global Root G2 | RSA-2048 | [5885](https://crt.sh/?caid=5885) | 40 | 89 | 423,019 | 423,108 | 20 |
| C=US, ST=Arizona, L=Scottsdale, O=Starfield Technologies, Inc., CN=Starfield Root Certificate Authority - G2 | RSA-2048 | [796](https://crt.sh/?caid=796) | 7 | 10 | 114,419 | 114,429 | 2 |
| OU=GlobalSign Root CA - R3, O=GlobalSign, CN=GlobalSign | RSA-2048 | [874](https://crt.sh/?caid=874) | 40 | 107 | 50,590 | 50,697 | 119 |
| C=PL, O=Unizeto Technologies S.A., OU=Certum Certification Authority, CN=Certum Trusted Network CA | RSA-2048 | [367](https://crt.sh/?caid=367) | 37 | 36 | 3,054 | 3,090 | 16 |
| C=HU, L=Budapest, O=Microsec Ltd., CN=Microsec e-Szigno Root CA 2009, emailAddress=info@e-szigno.hu | RSA-2048 | [778](https://crt.sh/?caid=778) | 32 | 66 | 1,507 | 1,573 | 791 |
| C=IN, OU=emSign PKI, O=eMudhra Technologies Limited, CN=emSign Root CA - G1 | RSA-2048 | [96590](https://crt.sh/?caid=96590) | 10 | 11 | 1,514 | 1,525 | 2 |
| C=CH, O=WISeKey, OU=OISTE Foundation Endorsed, CN=OISTE WISeKey Global Root GB CA | RSA-2048 | [14559](https://crt.sh/?caid=14559) | 15 | 14 | 1,170 | 1,184 | 5 |
| C=DE, O=D-Trust GmbH, CN=D-TRUST Root Class 3 CA 2 EV 2009 | RSA-2048 | [915](https://crt.sh/?caid=915) | 5 | 8 | 400 | 408 | 0 |
| C=DE, O=T-Systems Enterprise Services GmbH, OU=T-Systems Trust Center, CN=T-TeleSec GlobalRoot Class 2 | RSA-2048 | [6068](https://crt.sh/?caid=6068) | 28 | 26 | 314 | 340 | 12 |
| C=US, ST=Arizona, L=Scottsdale, O=Starfield Technologies, Inc., CN=Starfield Services Root Certificate Authority - G2 | RSA-2048 | [953](https://crt.sh/?caid=953) | 8 | 14 | 153 | 167 | 13 |
| C=US, O=DigiCert Inc, OU=www.digicert.com, CN=DigiCert Assured ID Root G2 | RSA-2048 | [5651](https://crt.sh/?caid=5651) | 40 | 153 | 0 | 153 | 11 |
| C=DE, O=T-Systems Enterprise Services GmbH, OU=T-Systems Trust Center, CN=T-TeleSec GlobalRoot Class 3 | RSA-2048 | [814](https://crt.sh/?caid=814) | 8 | 7 | 25 | 32 | 10 |
| C=DE, O=D-Trust GmbH, CN=D-TRUST Root Class 3 CA 2 2009 | RSA-2048 | [712](https://crt.sh/?caid=712) | 5 | 8 | 11 | 19 | 0 |
| C=TW, O=TAIWAN-CA, OU=Root CA, CN=TWCA Root Certification Authority | RSA-2048 | [1240](https://crt.sh/?caid=1240) | 8 | 3 | 10 | 13 | 8 |
| C=TR, L=Gebze - Kocaeli, O=Turkiye Bilimsel ve Teknolojik Arastirma Kurumu - TUBITAK, OU=Kamu Sertifikasyon Merkezi - Kamu SM, CN=TUBITAK Kamu SM SSL Kok Sertifikasi - Surum 1 | RSA-2048 | [30475](https://crt.sh/?caid=30475) | 3 | 3 | 9 | 12 | 3 |
| C=PL, O=Krajowa Izba Rozliczeniowa S.A., CN=SZAFIR ROOT CA2 | RSA-2048 | [14976](https://crt.sh/?caid=14976) | 6 | 7 | 4 | 11 | 3 |

**Direct issuance: 608 unexpired certificates.**
**Including child CAs one level down: 18,482,009 unexpired certificates.**
