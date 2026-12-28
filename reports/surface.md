# RSA-2048 dependency surface — measured rows

Generated 2026-12-28 16:29 UTC. Map and reasoning: [surface/SURFACE.md](../surface/SURFACE.md).

## TLS fleet

- domains requested: 300, reachable: 207, failed: 93
- **143 (69.1%) serve a chain containing RSA≤2048**
- leaf only: 31 · via intermediate: 106 · via root: 17
- protocols: {'TLSv1.3': 185, 'TLSv1.2': 22}

| domain | weak links | chain |
|--------|-----------|-------|
| google.com | intermediate | EC-256 → RSA-2048 → RSA-4096 |
| googleapis.com | intermediate | EC-256 → RSA-2048 → RSA-4096 |
| youtube.com | intermediate | EC-256 → RSA-2048 → RSA-4096 |
| fbcdn.net | leaf, intermediate | RSA-2048 → RSA-2048 |
| amazonaws.com | leaf, intermediate, intermediate | RSA-2048 → RSA-2048 → RSA-2048 |
| facebook.com | intermediate | EC-256 → RSA-2048 |
| microsoft.com | leaf, root | RSA-2048 → RSA-4096 → RSA-4096 → RSA-2048 |
| gstatic.com | intermediate | EC-256 → RSA-2048 → RSA-4096 |
| twitter.com | leaf, intermediate | RSA-2048 → RSA-2048 → RSA-4096 |
| instagram.com | intermediate | EC-256 → RSA-2048 |
| appsflyersdk.com | leaf, intermediate, intermediate | RSA-2048 → RSA-2048 → RSA-2048 |
| linkedin.com | leaf, intermediate, root | RSA-2048 → RSA-2048 → RSA-2048 |
| googlevideo.com | leaf, intermediate | RSA-2048 → RSA-2048 → RSA-4096 |
| googletagmanager.com | intermediate | EC-256 → RSA-2048 → RSA-4096 |
| amazon.com | leaf, intermediate, intermediate | RSA-2048 → RSA-2048 → RSA-2048 |

## DNSSEC

- zones measured: 23, signed with RSA: 13, **affected (RSA≤2048 or SHA-1): 13**

| zone | keys | severity |
|------|------|----------|
| . | ZSK RSASHA256-2048, ZSK RSASHA256-2048, KSK RSASHA256-2048, KSK RSASHA256-2048 | high |
| com | ZSK ECDSAP256SHA256-256, KSK ECDSAP256SHA256-256 | ok |
| net | ZSK ECDSAP256SHA256-256, KSK ECDSAP256SHA256-256 | ok |
| org | ZSK RSASHA256-1024, ZSK RSASHA256-1024, KSK RSASHA256-2048, KSK RSASHA256-2048 | high |
| info | ZSK RSASHA256-1024, ZSK RSASHA256-1024, KSK RSASHA256-2048, KSK RSASHA256-2048 | high |
| biz | ZSK ECDSAP256SHA256-256, KSK ECDSAP256SHA256-256 | ok |
| io | ZSK RSASHA256-1024, ZSK RSASHA256-1024, KSK RSASHA256-2048, KSK RSASHA256-2048 | high |
| in | ZSK ECDSAP256SHA256-256, KSK ECDSAP256SHA256-256 | ok |
| uk | ZSK RSASHA256-2048, KSK RSASHA256-2048 | high |
| de | ZSK RSASHA256-1024, KSK RSASHA256-2048 | high |
| nl | ZSK ECDSAP256SHA256-256, KSK ECDSAP256SHA256-256 | ok |
| fr | ZSK ECDSAP256SHA256-256, KSK ECDSAP256SHA256-256 | ok |
| eu | ZSK RSASHA256-1024, KSK RSASHA256-2048 | high |
| se | ZSK RSASHA256-2048, KSK RSASHA256-2048 | high |
| ch | ZSK ECDSAP256SHA256-256, ZSK ECDSAP256SHA256-256, KSK ECDSAP256SHA256-256, KSK ECDSAP256SHA256-256 | ok |
| pl | ZSK RSASHA256-2048, KSK RSASHA256-4096 | high |
| jp | ZSK RSASHA256-1024, ZSK RSASHA256-1024, KSK RSASHA256-2048 | high |
| au | ZSK RSASHA256-2048, ZSK RSASHA256-2048, KSK RSASHA256-2048 | high |
| ca | ZSK ECDSAP256SHA256-256, KSK ECDSAP256SHA256-256 | ok |
| br | ZSK ECDSAP256SHA256-256, KSK ECDSAP256SHA256-256 | ok |
| ru | ZSK RSASHA256-1024, KSK RSASHA256-2048 | high |
| cn | ZSK RSASHA256-1024, KSK RSASHA256-2048 | high |
| za | — | medium |

## DKIM

- domains probed: 20, publishing DKIM: 8, records found: 19
- RSA key sizes: {'1024': 11, '2048': 8}
- **records at RSA≤1024 or ≤2048: 19**

| domain | selector | key |
|--------|----------|-----|
| github.com | google | RSA-2048 |
| github.com | k1 | RSA-1024 |
| github.com | k2 | RSA-2048 |
| github.com | s1 | RSA-2048 |
| github.com | s2 | RSA-2048 |
| github.com | selector1 | RSA-1024 |
| gitlab.com | google | RSA-1024 |
| gitlab.com | k1 | RSA-1024 |
| gitlab.com | mail | RSA-1024 |
| microsoft.com | selector2 | RSA-1024 |
| outlook.com | selector1 | RSA-2048 |
| outlook.com | selector2 | RSA-2048 |
| paypal.com | s1 | RSA-2048 |
| paypal.com | s2 | RSA-1024 |
| proton.me | protonmail | RSA-2048 |
| stripe.com | google | RSA-1024 |
| stripe.com | s1 | RSA-1024 |
| stripe.com | s2 | RSA-1024 |
| yandex.com | mail | RSA-1024 |

## OIDC / JWT issuers

- issuers probed: 18, readable: 12
- **signing with RSA≤2048: 9**

| issuer | keys | severity |
|--------|------|----------|
| Google | RSA-2048, RSA-2048 | high |
| Microsoft | RSA-2048, RSA-2048, RSA-2048, RSA-2048, RSA-2048 | high |
| Apple | RSA-2048, RSA-2048, RSA-2048 | high |
| Okta demo | — | medium |
| Auth0 demo | — | medium |
| Keycloak demo | — | medium |
| GitHub | — | medium |
| GitLab | RSA-4096, RSA-2048, RSA-2048 | high |
| Salesforce | RSA-4096, RSA-4096, RSA-4096 | ok |
| Ping | — | medium |
| OneLogin | RSA-2048 | high |
| JumpCloud | RSA-4096, RSA-4096 | ok |
| LinkedIn | RSA-4096 | ok |
| Slack | RSA-2048 | high |
| Zoom | RSA-2048 | high |
| Box | — | medium |
| Atlassian | RSA-2048, RSA-2048, RSA-2048, RSA-2048, RSA-2048 | high |
| Dropbox | RSA-2048, RSA-2048, RSA-2048, RSA-2048, RSA-2048 | high |

