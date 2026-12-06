// Unit tests for base64url, ASN.1 DER RSA SPKI parsing, RFC 7638 JWK thumbprint,
// JWS signing, and PKCS#10 wildcard CSR generation.

import acme show create-csr extract-x509-not-after JwsSigner rsa-key-pair-from-private-der
import acme.base64url as b64u
import crypto.rsa
import encoding.base64
import encoding.json
import expect show *

main args/List:
  // 1. base64url unpadded round-trip
  samples := [#[], #[0x01], #[0x01, 0x02], #[0x01, 0x02, 0x03], #[0xff, 0xfe, 0x3b, 0x3e]]
  samples.do: | s/ByteArray |
    enc := b64u.encode s
    expect (not (enc.contains "="))
    expect (not (enc.contains "+"))
    expect (not (enc.contains "/"))
    dec := b64u.decode enc
    expect-equals s dec

  // 2. RSA JWK + RFC 7638 thumbprint + JWS RS256 verification
  key := rsa.RsaKey.generate --bits=2048
  signer := JwsSigner key
  jwk := signer.jwk
  expect-equals "RSA" jwk["kty"]
  expect-equals 43 signer.thumbprint.size
  digest := signer.dns01-digest "test-challenge-token"
  expect-equals 43 digest.size

  jws-bytes := signer.sign --url="https://acme.example/new-account" --nonce="nonce-123" --payload={ "termsOfServiceAgreed": true }
  jws-map := (json.decode jws-bytes) as Map
  signing-input := "$(jws-map["protected"]).$(jws-map["payload"])"
  sig := b64u.decode (jws-map["signature"] as string)
  expect (key.verify signing-input sig --hash=rsa.RsaKey.SHA-256)

  // POST-as-GET JWS (empty payload)
  get-bytes := signer.sign --url="https://acme.example/order/1" --nonce="nonce-456" --payload=null --kid="https://acme.example/acct/1"
  get-map := (json.decode get-bytes) as Map
  expect-equals "" get-map["payload"]

  // 3. PKCS#10 CSR with single + wildcard SANs
  csr-der := create-csr --key-pair=key --domains=["quiet-otter.iot.hexe.monster", "*.quiet-otter.iot.hexe.monster"]
  expect (csr-der.size > 200)
  expect-equals 0x30 csr-der[0] // ASN.1 SEQUENCE

  // 4. RSA key DER round-trip
  restored := rsa-key-pair-from-private-der key.private-key.der
  sig2 := restored.sign "hello-der" --hash=rsa.RsaKey.SHA-256
  expect (key.verify "hello-der" sig2 --hash=rsa.RsaKey.SHA-256)

  // 5. Optional X.509 notAfter check against openssl cert passed on CLI
  if args.size >= 2 and args[0] == "--check-cert":
    cert-pem := (b64u.decode args[1]).to-string
    expected-ts := int.parse args[2]
    parsed-ts := extract-x509-not-after cert-pem
    expect-not-null parsed-ts
    expect-equals expected-ts parsed-ts

  if args.contains "--dump-csr-b64":
    print "CSR_B64:$(base64.encode csr-der)"
  else:
    print "csr_jws_test passed!"
