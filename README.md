# toit-acme

Pure-Toit ACMEv2 (RFC 8555) client library with `dns-01` support, built-in `lancert.dev` / `acme-dns` / `cert-provider-for-toit` DNS challenge provider, and PKCS#10 DER CSR generation.

## Features
- Pure Toit v2.0.0 implementation using `crypto.rsa`, `crypto.sha256`, and `tls`.
- RFC 7515 RS256 JWS signing + RFC 7638 JWK thumbprints + automatic `Replay-Nonce` & `badNonce` handling.
- PKCS#10 DER CSR generator supporting both single-name and wildcard (`*.host`) SANs.
- Pluggable `DnsChallengeProvider` interface with built-in `AcmeDnsProvider` (compatible with `lancert.dev`, `acme-dns`, and `cert-provider-for-toit`, including `update-ip`).

## Example
See [examples/esp32_acme_lancert.toit](examples/esp32_acme_lancert.toit).
