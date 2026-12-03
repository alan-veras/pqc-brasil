# pqc-brasil

Do Brazilian bank, university and government sites negotiate a post-quantum TLS key exchange when the client offers it?

**Dashboard:** https://alan-veras.github.io/pqc-brasil/

## Method

For each host in [`sites.csv`](sites.csv), one `openssl s_client` handshake offering `X25519MLKEM768:X25519:P-256:P-384`. No HTTP request, no port or subdomain scanning. A GitHub Actions job runs it weekly and publishes the result with GitHub Pages. Two control cases run first; if the script cannot report a "no", nothing is published.

## Limits

- Only the listed host is tested, not apps, logged-in areas or APIs.
- The answer may come from a CDN and may differ by region. The scheduled run happens on a GitHub runner, not in Brazil by guarantee.
- "Classical" does not mean a site is unsafe today. "Not measured" means the connection failed from the test machine.
- Certificates are reported separately and are not post-quantum when they are RSA or ECC.

## Run it yourself

Requires OpenSSL 3.5+, Bash, coreutils and jq.

```bash
./scripts/check.sh   # writes docs/data/latest.json
```

## Add or remove a site

Open an issue. Organisations can ask for their site to be removed.
