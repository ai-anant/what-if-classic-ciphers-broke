# Credential audit

The CA system is one RSA dependency. These are the others: the keys and tokens that
are signed, verified or trusted every day, and that quietly keep 2048-bit RSA in the
trust path.

None of these scripts discover material on the internet. You point them at your own
keys, tokens and endpoints.

```bash
pip install -r ../requirements.txt
```

## audit_ssh.py

Private keys, `authorized_keys`, `known_hosts` and `sshd_config`.

```bash
python audit_ssh.py --path ~/.ssh --path /etc/ssh --sshd-config /etc/ssh/sshd_config
python audit_ssh.py --scan /home --json > ssh-audit.json
```

- Key size is read **without the passphrase** (the public half is embedded in
  `openssh-key-v1` files), so encrypted keys are still classified.
- Reports key type, size, encryption state and the file:line for every entry.
- `sshd_config` is checked for `ssh-rsa` (SHA-1 signatures): group1-SHA1 KEX, 3DES,
  RC4, MD5 MACs, empty passwords, root login.
- Exit code 1 when anything at or above `--fail-on` (default `high`) is found.

| verdict | example |
|---------|---------|
| critical | RSA-1024, DSA-1024 |
| high | RSA-2048 (forgeable under the hypothesis) |
| medium | unencrypted private key |
| ok | RSA-4096, Ed25519, ECDSA |

## audit_jwt.py

Algorithms and the verifier's real key size.

```bash
python audit_jwt.py --token "$TOKEN" --jwks https://issuer.example.com/jwks
python audit_jwt.py --file tokens.txt --key public.pem --json
```

A JWT alone cannot tell you its key size, `RS256` means "RSA + SHA-256", not
"2048 bits". Supply `--jwks` (URL or file) or `--key` (PEM). Without it the script
reports `medium` instead of guessing.

Flags `alg=none`, HS\* (and the RS→HS confusion risk), `jku`/`x5u` header injection,
`kid` path traversal, missing `exp`, absurd lifetimes, future `iat`, missing `aud`.
Decoding only: no signature is verified.

## audit_oauth.py

Opaque and JWT bearer tokens, provider metadata, client secrets.

```bash
python audit_oauth.py --issuer https://accounts.example.com
python audit_oauth.py --issuer https://accounts.example.com --token "$TOKEN" \
    --introspect https://accounts.example.com/oauth2/introspect \
    --client-id "$OAUTH_CLIENT_ID" --client-secret "$OAUTH_CLIENT_SECRET"
python audit_oauth.py --client-secret "$SECRET"
```

- OIDC discovery → `id_token_signing_alg_values_supported`, PKCE support, client auth
  methods, and the actual signing key sizes from `jwks_uri`.
- Opaque tokens → RFC 7662 introspection when an endpoint is given; otherwise the
  script reports that semantics are unverified rather than inventing a verdict.
- Client secrets → length, distinct characters, Shannon entropy, known defaults.

## audit_x509.py

Every link in a live TLS chain.

```bash
python audit_x509.py --host example.com --host api.example.com:8443
python audit_x509.py --hosts-file hosts.txt --json
```

A leaf signed by a forgeable intermediate is forgeable, so the whole chain is walked
and each certificate is scored. Also reports negotiated protocol, signature hash
(SHA-1): expiry and chain depth.

## Shared output contract

Every script:

- prints a human table by default, `--json` for machine consumption;
- uses the same severity scale (`critical` > `high` > `medium` > `low` > `info` > `ok`);
- exits non-zero at or above `--fail-on` (default `high`) so it composes in CI;
- never prints secrets, fingerprints, sizes and verdicts only.

## Limits

- Decoding is not verification. A token that fails these checks may still be valid
  for its issuer, and one that passes may still be forgeable elsewhere.
- `known_hosts` checks the key you have pinned, not the key the server serves now.
- `audit_x509.py` inherits whatever OpenSSL trusts locally; it does not consult
  `ca-analysis/data`.
