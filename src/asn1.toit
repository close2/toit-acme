// Copyright (C) 2026 Contributors.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import io

TAG-INTEGER          ::= 0x02
TAG-BIT-STRING       ::= 0x03
TAG-OCTET-STRING     ::= 0x04
TAG-NULL             ::= 0x05
TAG-OID              ::= 0x06
TAG-SEQUENCE         ::= 0x30
TAG-SET              ::= 0x31
TAG-CONTEXT-0-CONSTR ::= 0xA0
TAG-CONTEXT-2-PRIM   ::= 0x82

encode-tlv tag/int content/ByteArray -> ByteArray:
  len := content.size
  len-bytes/ByteArray := ?
  if len < 0x80:
    len-bytes = #[len]
  else if len <= 0xff:
    len-bytes = #[0x81, len]
  else if len <= 0xffff:
    len-bytes = #[0x82, (len >> 8) & 0xff, len & 0xff]
  else:
    len-bytes = #[0x83, (len >> 16) & 0xff, (len >> 8) & 0xff, len & 0xff]

  out := ByteArray 1 + len-bytes.size + len
  out[0] = tag
  out.replace 1 len-bytes
  out.replace (1 + len-bytes.size) content
  return out

encode-concat items/List -> ByteArray:
  total := 0
  items.do: | item/ByteArray | total += item.size
  out := ByteArray total
  offset := 0
  items.do: | item/ByteArray |
    out.replace offset item
    offset += item.size
  return out

encode-sequence items/List -> ByteArray:
  return encode-tlv TAG-SEQUENCE (encode-concat items)

encode-set items/List -> ByteArray:
  return encode-tlv TAG-SET (encode-concat items)

encode-context-constructed index/int items/List -> ByteArray:
  return encode-tlv (0xA0 | (index & 0x1f)) (encode-concat items)

encode-context-primitive index/int content/io.Data -> ByteArray:
  return encode-tlv (0x80 | (index & 0x1f)) (ByteArray.from content)

encode-octet-string content/ByteArray -> ByteArray:
  return encode-tlv TAG-OCTET-STRING content

encode-bit-string content/ByteArray -> ByteArray:
  wrapped := ByteArray 1 + content.size
  wrapped[0] = 0x00 // 0 unused bits
  wrapped.replace 1 content
  return encode-tlv TAG-BIT-STRING wrapped

encode-null -> ByteArray:
  return #[TAG-NULL, 0x00]

encode-small-integer val/int -> ByteArray:
  if val < 0 or val > 127: throw "UNSUPPORTED_INTEGER"
  return encode-tlv TAG-INTEGER #[val]

encode-oid-bytes raw-oid/ByteArray -> ByteArray:
  return encode-tlv TAG-OID raw-oid

/**
Minimal DER TLV reader result.
*/
class DerNode:
  tag/int
  content/ByteArray
  next-offset/int

  constructor .tag .content .next-offset:

read-tlv data/ByteArray offset/int=0 -> DerNode:
  if offset >= data.size: throw "ASN1_TRUNCATED"
  tag := data[offset]
  pos := offset + 1
  if pos >= data.size: throw "ASN1_TRUNCATED"
  first-len := data[pos]
  pos++
  len := 0
  if (first-len & 0x80) == 0:
    len = first-len
  else:
    num-octets := first-len & 0x7f
    if num-octets == 0 or num-octets > 4 or pos + num-octets > data.size:
      throw "ASN1_INVALID_LENGTH"
    for i := 0; i < num-octets; i++:
      len = (len << 8) | data[pos + i]
    pos += num-octets
  if pos + len > data.size: throw "ASN1_LENGTH_OUT_OF_BOUNDS"
  content := data[pos .. pos + len]
  return DerNode tag content (pos + len)

/**
Parses a SubjectPublicKeyInfo DER blob (as returned by `rsa.RsaKey.public-key.der`)
and returns `[modulus_bytes, exponent_bytes]` as unsigned big-endian byte arrays
with leading ASN.1 sign-padding `0x00` bytes stripped.
*/
extract-rsa-public-components spki-der/ByteArray -> List:
  spki := read-tlv spki-der 0
  if spki.tag != TAG-SEQUENCE: throw "INVALID_SPKI"
  alg := read-tlv spki.content 0
  if alg.tag != TAG-SEQUENCE: throw "INVALID_SPKI_ALG"
  bit-str := read-tlv spki.content alg.next-offset
  if bit-str.tag != TAG-BIT-STRING or bit-str.content.size < 2 or bit-str.content[0] != 0:
    throw "INVALID_SPKI_BITSTRING"

  rsa-pub := read-tlv bit-str.content 1
  if rsa-pub.tag != TAG-SEQUENCE: throw "INVALID_RSA_PUBLIC_KEY"

  n-node := read-tlv rsa-pub.content 0
  if n-node.tag != TAG-INTEGER: throw "INVALID_RSA_MODULUS"
  e-node := read-tlv rsa-pub.content n-node.next-offset
  if e-node.tag != TAG-INTEGER: throw "INVALID_RSA_EXPONENT"

  return [strip-leading-zeros_ n-node.content, strip-leading-zeros_ e-node.content]

strip-leading-zeros_ bytes/ByteArray -> ByteArray:
  i := 0
  while i < bytes.size - 1 and bytes[i] == 0:
    i++
  return bytes[i..]
