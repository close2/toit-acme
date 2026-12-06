// Copyright (C) 2026 Contributors.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto.rsa
import crypto.sha256 show sha256
import encoding.json
import .asn1
import .base64url as b64u

/**
RSA (RS256) JWS signer and RFC 7638 JWK thumbprint calculator for ACMEv2 (RFC 8555).
*/
class JwsSigner:
  key-pair/rsa.RsaKeyPair
  n-b64_/string
  e-b64_/string
  thumbprint_/string

  constructor .key-pair:
    components := extract-rsa-public-components key-pair.public-key.der
    n-b64_ = b64u.encode (components[0] as ByteArray)
    e-b64_ = b64u.encode (components[1] as ByteArray)
    // RFC 7638 canonical JWK: lexicographical member order ("e", "kty", "n"), no whitespace
    canonical := "{\"e\":\"$e-b64_\",\"kty\":\"RSA\",\"n\":\"$n-b64_\"}"
    thumbprint_ = b64u.encode (sha256 canonical)

  /**
  Returns the RSA public key as a JWK map.
  */
  jwk -> Map:
    return {
      "kty": "RSA",
      "n": n-b64_,
      "e": e-b64_,
    }

  /**
  Returns the RFC 7638 SHA-256 JWK thumbprint (unpadded base64url).
  */
  thumbprint -> string:
    return thumbprint_

  /**
  Computes the ACME `dns-01` TXT record value: `base64url(sha256(token + "." + thumbprint))`.
  */
  dns01-digest token/string -> string:
    return b64u.encode (sha256 "$token.$thumbprint_")

  /**
  Produces an ACME Flattened JSON Web Signature (RFC 8555 Section 6.2).
  Pass `payload = null` for POST-as-GET requests (encodes empty `""` payload).
  Use `--kid` for existing accounts, or omit `--kid` to embed `jwk` (for `newAccount`).
  */
  sign -> ByteArray
      --url/string
      --nonce/string
      --payload/any=null
      --kid/string?=null:
    protected-header := {
      "alg": "RS256",
      "nonce": nonce,
      "url": url,
    }
    if kid:
      protected-header["kid"] = kid
    else:
      protected-header["jwk"] = jwk

    protected-b64 := b64u.encode (json.encode protected-header)
    payload-b64 := payload == null ? "" : (b64u.encode (json.encode payload))
    signing-input := "$protected-b64.$payload-b64"
    sig-bytes := key-pair.private-key.sign signing-input --hash=rsa.RsaKey.SHA-256
    sig-b64 := b64u.encode sig-bytes

    return json.encode {
      "protected": protected-b64,
      "payload": payload-b64,
      "signature": sig-b64,
    }
