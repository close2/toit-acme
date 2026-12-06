# toit-acme

Pure-Toit ACMEv2 (RFC 8555) client library and optional background service container with `dns-01` support, built-in `lancert.dev` / `acme-dns` / `cert-provider-for-toit` DNS challenge provider, X.509 `notAfter` parsing, and PKCS#10 DER CSR generation.

## Features
- **Dual-mode:** Run directly inside your app container (`AcmeClient` / `AcmeManager`) **or** as a standalone background Toit container (`AcmeServiceDaemon`) sharing certificates over [toit-cert-service](https://github.com/close2/toit-cert-service).
- **Drop-in compatible** with [toit-cert-client](https://github.com/close2/toit-cert-client) when used as a service container (`CERT-SERVICE-SELECTOR`).
- **Flash-friendly NVS storage (`BucketAcmeStore`):** Persists ACME RSA account key + `kid` across reboots, splits `meta`/`cert`/`key`, and generates new cert RSA keys before opening network sockets to minimize peak ESP32 heap.
- **Pure-Toit cryptography & X.509:** RS256 JWS signing, RFC 7638 JWK thumbprints, PKCS#10 DER CSR generation (single & wildcard SANs), and X.509 `notAfter` parser (`UTCTime` + `GeneralizedTime`).

## Mode 1: Direct In-Process Usage (Single Container)
See [examples/esp32_acme_lancert.toit](examples/esp32_acme_lancert.toit) (or use `AcmeManager` with `BucketAcmeStore`).

## Mode 2: Separate Service Container (ESP32 Jaguar)
```bash
jag container install acme-daemon containers/acme-daemon.toit
jag run tools/provision.toit -- --api-base=https://iot-cert.hexe.monster --admin-token=<ADMIN_TOKEN> --ip=192.168.1.50
```
Consumer containers only import [toit-cert-service](https://github.com/close2/toit-cert-service) (`CertificateServiceClient`).
