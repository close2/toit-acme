// Copyright (C) 2026 Contributors.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto.rsa
import .asn1

// 1.2.840.113549.1.9.14 (PKCS#9 extensionRequest)
OID-EXTENSION-REQUEST_ ::= #[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e]
// 2.5.29.17 (subjectAltName)
OID-SUBJECT-ALT-NAME_  ::= #[0x55, 0x1d, 0x11]
// 1.2.840.113549.1.1.11 (sha256WithRSAEncryption)
OID-SHA256-WITH-RSA_   ::= #[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]

/**
Creates a DER-encoded PKCS#10 Certificate Signing Request (RFC 2986) signed
with RSA SHA-256 for the given $domains (placed in the SubjectAlternativeName extension).
*/
create-csr --key-pair/rsa.RsaKeyPair --domains/List -> ByteArray:
  if domains.is-empty: throw "INVALID_ARGUMENT"

  // GeneralNames ::= SEQUENCE OF GeneralName (dNSName [2] IA5String)
  san-entries := domains.map: | domain/string |
    encode-context-primitive 2 domain
  san-der := encode-sequence san-entries

  // Extension ::= SEQUENCE { extnID OID, extnValue OCTET STRING }
  san-ext := encode-sequence [
    encode-oid-bytes OID-SUBJECT-ALT-NAME_,
    encode-octet-string san-der,
  ]

  // Extensions ::= SEQUENCE OF Extension
  extensions := encode-sequence [san-ext]

  // Attribute ::= SEQUENCE { type OID, values SET OF ANY }
  ext-req-attr := encode-sequence [
    encode-oid-bytes OID-EXTENSION-REQUEST_,
    encode-set [extensions],
  ]

  // CertificationRequestInfo ::= SEQUENCE {
  //   version INTEGER (0),
  //   subject Name (empty SEQUENCE),
  //   subjectPKInfo SubjectPublicKeyInfo,
  //   attributes [0] IMPLICIT Attributes
  // }
  req-info := encode-sequence [
    encode-small-integer 0,
    encode-sequence [],
    key-pair.public-key.der,
    encode-context-constructed 0 [ext-req-attr],
  ]

  signature := key-pair.private-key.sign req-info --hash=rsa.RsaKey.SHA-256
  sig-alg := encode-sequence [
    encode-oid-bytes OID-SHA256-WITH-RSA_,
    encode-null,
  ]

  return encode-sequence [
    req-info,
    sig-alg,
    encode-bit-string signature,
  ]
