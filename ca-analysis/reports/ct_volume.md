# Unexpired certificates behind RSA ≤2048 CAs

Generated 2026-12-19T12:07:28+00:00 · source bundle `e356a5219f234da6…` · 16/20 CAs measured

`direct` = certificates the CA signed itself (for a root: mostly intermediates).
A CA whose child fetches failed is retried on the next run, and its subtree is a floor.
`subtree` = direct + everything its child CAs signed (one level down).

| CA | key | CA ID | child CAs | direct | via child CAs | subtree | expired |
|----|-----|-------|----------:|-------:|--------------:|--------:|--------:|
| C=US, O=Amazon, CN=Amazon Root CA 1 | RSA-2048 | [9323](https://crt.sh/?caid=9323) | 35 | 40 | 6,515,549 | 6,515,589 | 7 |
| C=US, ST=Arizona, L=Scottsdale, O=GoDaddy.com, Inc., CN=Go Daddy Root Certificate Authority - G2 | RSA-2048 | [903](https://crt.sh/?caid=903) | 5 | 6 | 1,812,169 | 1,812,175 | 2 |
| C=US, O=DigiCert Inc, OU=www.digicert.com, CN=DigiCert Global Root G2 | RSA-2048 | [5885](https://crt.sh/?caid=5885) | 40 | 89 | 163,114 | 163,203 | 20 |
| OU=GlobalSign Root CA - R3, O=GlobalSign, CN=GlobalSign | RSA-2048 | [874](https://crt.sh/?caid=874) | 40 | 107 | 48,575 | 48,682 | 119 |
| C=IN, OU=emSign PKI, O=eMudhra Technologies Limited, CN=emSign Root CA - G1 | RSA-2048 | [96590](https://crt.sh/?caid=96590) | 10 | 11 | 1,707 | 1,718 | 2 |
| C=HU, L=Budapest, O=Microsec Ltd., CN=Microsec e-Szigno Root CA 2009, emailAddress=info@e-szigno.hu | RSA-2048 | [778](https://crt.sh/?caid=778) | 32 | 66 | 1,561 | 1,627 | 791 |
| C=CH, O=WISeKey, OU=OISTE Foundation Endorsed, CN=OISTE WISeKey Global Root GB CA | RSA-2048 | [14559](https://crt.sh/?caid=14559) | 15 | 14 | 1,028 | 1,042 | 5 |
| C=DE, O=D-Trust GmbH, CN=D-TRUST Root Class 3 CA 2 EV 2009 | RSA-2048 | [915](https://crt.sh/?caid=915) | 5 | 8 | 394 | 402 | 0 |
| C=US, O=DigiCert Inc, OU=www.digicert.com, CN=DigiCert Assured ID Root G2 | RSA-2048 | [5651](https://crt.sh/?caid=5651) | 40 | 153 | 0 | 153 | 11 |
| C=DE, O=T-Systems Enterprise Services GmbH, OU=T-Systems Trust Center, CN=T-TeleSec GlobalRoot Class 2 | RSA-2048 | [6068](https://crt.sh/?caid=6068) | 28 | 26 | 117 | 143 | 12 |
| C=DE, O=T-Systems Enterprise Services GmbH, OU=T-Systems Trust Center, CN=T-TeleSec GlobalRoot Class 3 | RSA-2048 | [814](https://crt.sh/?caid=814) | 8 | 7 | 25 | 32 | 10 |
| C=DE, O=D-Trust GmbH, CN=D-TRUST Root Class 3 CA 2 2009 | RSA-2048 | [712](https://crt.sh/?caid=712) | 5 | 8 | 11 | 19 | 0 |
| C=TW, O=TAIWAN-CA, OU=Root CA, CN=TWCA Root Certification Authority | RSA-2048 | [1240](https://crt.sh/?caid=1240) | 8 | 3 | 10 | 13 | 8 |
| C=TR, L=Gebze - Kocaeli, O=Turkiye Bilimsel ve Teknolojik Arastirma Kurumu - TUBITAK, OU=Kamu Sertifikasyon Merkezi - Kamu SM, CN=TUBITAK Kamu SM SSL Kok Sertifikasi - Surum 1 | RSA-2048 | [30475](https://crt.sh/?caid=30475) | 3 | 3 | 9 | 12 | 3 |
| C=PL, O=Krajowa Izba Rozliczeniowa S.A., CN=SZAFIR ROOT CA2 | RSA-2048 | [14976](https://crt.sh/?caid=14976) | 6 | 7 | 4 | 11 | 3 |
| C=US, ST=Arizona, L=Scottsdale, O=Starfield Technologies, Inc., CN=Starfield Root Certificate Authority - G2 | RSA-2048 | [4390](https://crt.sh/?caid=4390) | 0 | 0 | 0 | 0 | 0 |

**Direct issuance: 548 unexpired certificates.**
**Including child CAs one level down: 8,544,821 unexpired certificates.**
