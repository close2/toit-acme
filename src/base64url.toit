// Copyright (C) 2026 Contributors.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import encoding.base64
import io

/**
Encodes $data as unpadded base64url (RFC 4648 Section 5 / RFC 7515).
*/
encode data/io.Data -> string:
  encoded := base64.encode data --url-mode
  return encoded.trim --right "="

/**
Decodes an unpadded or padded base64url string into bytes.
*/
decode str/string -> ByteArray:
  unpadded := str.trim --right "="
  return base64.decode unpadded --url-mode
