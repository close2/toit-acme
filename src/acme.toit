// Copyright (C) 2026 Contributors.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import cert-service show CERT-SERVICE-SELECTOR CertificateInfo CertificateServiceClient CertificateSubscription
import certificate-roots
import crypto.rsa
import encoding.json
import http
import net
import net.x509
import tls

import .asn1 show extract-x509-not-after
import .base64url as b64u
import .csr show create-csr
import .daemon show AcmeServiceDaemon
import .dns-provider show AcmeDnsCredentials AcmeDnsProvider DnsChallengeProvider
import .jws show JwsSigner
import .store show AcmeManager AcmeStore BucketAcmeStore MemoryAcmeStore

export AcmeDnsCredentials AcmeDnsProvider DnsChallengeProvider create-csr JwsSigner
export AcmeManager AcmeStore BucketAcmeStore MemoryAcmeStore AcmeServiceDaemon
export CERT-SERVICE-SELECTOR CertificateInfo CertificateServiceClient CertificateSubscription
export extract-x509-not-after

/**
Reconstructs an $rsa.RsaKeyPair from a DER-encoded RSA private key blob.
*/
rsa-key-pair-from-private-der der/ByteArray -> rsa.RsaKeyPair:
  priv := rsa.RsaKey.parse-private der
  pub := rsa.RsaKey.parse-public der
  return rsa.RsaKeyPair priv pub

/**
Certificate chain and private key issued by an ACMEv2 server.
*/
class IssuedCertificate:
  domains/List
  cert-pem/string
  key-pem/string
  expires-at/int

  constructor --.domains --.cert-pem --.key-pem --expires-at/int?=null:
    if expires-at != null:
      this.expires-at = expires-at
    else:
      parsed := extract-x509-not-after cert-pem
      this.expires-at = parsed ? parsed : (Time.now.s-since-epoch + 90 * 86400)

  /**
  Converts this issued certificate and key into a $tls.Certificate.
  */
  to-tls-certificate -> tls.Certificate:
    parsed := x509.Certificate.parse cert-pem
    return tls.Certificate parsed key-pem

  /**
  Converts this issued certificate into a $CertificateInfo for IPC transfer or storage.
  */
  to-certificate-info -> CertificateInfo
      --hostname/string=(domains[0] as string)
      --wildcard/bool=(domains.any: (it as string).starts-with "*.")
      --ip/string="":
    return CertificateInfo
        --hostname=hostname
        --cert-pem=cert-pem
        --key-pem=key-pem
        --expires-at=expires-at
        --wildcard=wildcard
        --ip=ip

/**
Pure-Toit ACMEv2 (RFC 8555) client supporting `dns-01` challenges.
*/
class AcmeClient:
  static LETS-ENCRYPT-PRODUCTION ::= "https://acme-v02.api.letsencrypt.org/directory"
  static LETS-ENCRYPT-STAGING    ::= "https://acme-staging-v02.api.letsencrypt.org/directory"

  directory-url/string
  signer_/JwsSigner
  account-url_/string? := null
  directory_/Map? := null
  nonce_/string? := null

  network_/net.Client
  http-client_/http.Client
  owns-network_/bool

  static common-roots-installed_/bool := false

  constructor
      --directory-url/string=LETS-ENCRYPT-PRODUCTION
      --account-key/rsa.RsaKeyPair?=(rsa.RsaKey.generate --bits=2048)
      --account-url/string?=null
      --network/net.Client?=null
      --root-certificates/List=[]
      --install-common-roots/bool=true:
    this.directory-url = directory-url
    signer_ = JwsSigner account-key
    account-url_ = account-url
    if install-common-roots and not common-roots-installed_:
      certificate-roots.install-common-trusted-roots
      common-roots-installed_ = true
    owns-network_ = network == null
    network_ = network ? network : net.open
    http-client_ = http.Client network_ --root-certificates=root-certificates

  close -> none:
    http-client_.close
    if owns-network_:
      network_.close

  account-url -> string?:
    return account-url_

  account-private-key-der -> ByteArray:
    return signer_.key-pair.private-key.der

  /**
  Fetches and caches the ACME directory metadata.
  */
  directory -> Map:
    if directory_: return directory_
    resp := http-client_.get --uri=directory-url
    bytes := resp.body.read-all
    if resp.status-code != 200:
      throw "ACME_DIRECTORY_ERROR: HTTP $resp.status-code $(bytes.to-string-non-throwing)"
    directory_ = (json.decode bytes) as Map
    return directory_

  /**
  Registers or retrieves the ACME account URL (`kid`) for this client's account key.
  */
  ensure-account --contact-emails/List=[] -> string:
    if account-url_: return account-url_
    dir := directory
    new-account-url := dir["newAccount"] as string
    contacts := contact-emails.map: | email/string |
      email.starts-with "mailto:" ? email : "mailto:$email"
    payload := {
      "termsOfServiceAgreed": true,
      "contact": contacts,
    }
    res := post-jws_ new-account-url payload --use-jwk=true
    kid := res.headers.single "Location"
    if not kid:
      throw "ACME_ACCOUNT_MISSING_LOCATION"
    account-url_ = kid
    return kid

  /**
  Convenience wrapper for LAN hostnames, optionally requesting both `hostname` and `*.hostname`.
  */
  obtain-lan-certificate -> IssuedCertificate
      --hostname/string
      --wildcard/bool=false
      --dns-provider/DnsChallengeProvider
      --cert-key/rsa.RsaKeyPair?=(rsa.RsaKey.generate --bits=2048)
      --propagation-delay/Duration=(Duration --s=5)
      --max-polls/int=30:
    domains := wildcard ? [hostname, "*.$hostname"] : [hostname]
    return obtain-certificate
        --domains=domains
        --dns-provider=dns-provider
        --cert-key=cert-key
        --propagation-delay=propagation-delay
        --max-polls=max-polls

  /**
  Runs a full RFC 8555 order with `dns-01` challenges for $domains and returns $IssuedCertificate.
  */
  obtain-certificate -> IssuedCertificate
      --domains/List
      --dns-provider/DnsChallengeProvider
      --cert-key/rsa.RsaKeyPair?=(rsa.RsaKey.generate --bits=2048)
      --propagation-delay/Duration=(Duration --s=5)
      --max-polls/int=30:
    if domains.is-empty: throw "INVALID_ARGUMENT"
    ensure-account
    dir := directory
    new-order-url := dir["newOrder"] as string

    identifiers := domains.map: | d/string | { "type": "dns", "value": d }
    order-res := post-jws_ new-order-url { "identifiers": identifiers }
    order-url := order-res.headers.single "Location"
    order-data := (json.decode order-res.body) as Map
    if not order-url:
      throw "ACME_ORDER_MISSING_LOCATION"

    authz-urls := order-data["authorizations"] as List
    presented := [] // List of [domain, txt_digest, authz_url, chal_url]

    try:
      // 1. Collect pending dns-01 challenges and present all TXT digests
      authz-urls.do: | authz-url/string |
        authz-res := post-jws_ authz-url null
        authz := (json.decode authz-res.body) as Map
        status := authz["status"]
        if status == "valid": continue.do
        if status != "pending":
          throw "ACME_UNEXPECTED_AUTHZ_STATUS: $status"

        ident := authz["identifier"] as Map
        domain := ident["value"] as string
        chal := find-dns01-challenge_ (authz["challenges"] as List)
        token := chal["token"] as string
        chal-url := chal["url"] as string
        txt-digest := signer_.dns01-digest token

        dns-provider.present --domain=domain --txt-digest=txt-digest
        presented.add [domain, txt-digest, authz-url, chal-url]

      // 2. Wait for DNS propagation and notify ACME server
      if not presented.is-empty:
        if propagation-delay > Duration.ZERO:
          sleep propagation-delay
        presented.do: | entry/List |
          chal-url := entry[3] as string
          post-jws_ chal-url {:}

        // 3. Poll every pending authorization until valid
        presented.do: | entry/List |
          authz-url := entry[2] as string
          poll-status_ authz-url "valid" --max-polls=max-polls

      // 4. Generate CSR and finalize order
      csr-der := create-csr --key-pair=cert-key --domains=domains
      finalize-url := order-data["finalize"] as string
      finalize-res := post-jws_ finalize-url { "csr": (b64u.encode csr-der) }
      finalized := (json.decode finalize-res.body) as Map

      cert-url := finalized.get "certificate"
      if not cert-url:
        finalized = poll-status_ order-url "valid" --max-polls=max-polls
        cert-url = finalized.get "certificate"
      if not cert-url:
        throw "ACME_MISSING_CERTIFICATE_URL"

      // 5. Download PEM certificate chain
      cert-res := post-jws_ (cert-url as string) null --accept="application/pem-certificate-chain"
      cert-pem := cert-res.body.to-string

      return IssuedCertificate
          --domains=domains
          --cert-pem=cert-pem
          --key-pem=cert-key.private-key.to-pem
    finally:
      presented.do: | entry/List |
        catch: dns-provider.cleanup --domain=(entry[0] as string) --txt-digest=(entry[1] as string)

  static find-dns01-challenge_ challenges/List -> Map:
    challenges.do: | c |
      chal := c as Map
      if chal["type"] == "dns-01": return chal
    throw "ACME_NO_DNS01_CHALLENGE"

  poll-status_ url/string target-status/string --max-polls/int -> Map:
    for i := 0; i < max-polls; i++:
      res := post-jws_ url null
      data := (json.decode res.body) as Map
      status := data["status"]
      if status == target-status: return data
      if status == "invalid":
        throw "ACME_CHALLENGE_OR_ORDER_INVALID: $(res.body.to-string-non-throwing)"
      sleep --ms=2000
    throw "ACME_POLL_TIMEOUT: $url"

  fetch-nonce_ -> string:
    if nonce_:
      n := nonce_
      nonce_ = null
      return n
    new-nonce-url := directory["newNonce"] as string
    resp := http-client_.request http.HEAD null --uri=new-nonce-url
    resp.drain
    n := resp.headers.single "Replay-Nonce"
    if not n:
      get-resp := http-client_.get --uri=new-nonce-url
      get-resp.drain
      n = get-resp.headers.single "Replay-Nonce"
    if not n:
      throw "ACME_NO_REPLAY_NONCE"
    return n

  post-jws_ url/string payload/any --use-jwk/bool=false --accept/string="application/json" -> AcmeHttpResult_:
    for attempt := 0; attempt < 3; attempt++:
      nonce := fetch-nonce_
      kid := use-jwk ? null : account-url_
      body := signer_.sign --url=url --nonce=nonce --payload=payload --kid=kid
      headers := http.Headers
      headers.set "Accept" accept

      resp := http-client_.request http.POST body
          --uri=url
          --headers=headers
          --content-type="application/jose+json"
      next-nonce := resp.headers.single "Replay-Nonce"
      if next-nonce: nonce_ = next-nonce
      resp-bytes := resp.body.read-all

      if 200 <= resp.status-code < 300:
        return AcmeHttpResult_ resp.status-code resp.headers resp-bytes

      if resp.status-code == 400:
        err-text := resp-bytes.to-string-non-throwing
        if err-text.contains "badNonce":
          continue

      throw "ACME_HTTP_ERROR: $resp.status-code $(resp-bytes.to-string-non-throwing)"

    throw "ACME_BAD_NONCE_RETRY_EXHAUSTED"

class AcmeHttpResult_:
  status-code/int
  headers/http.Headers
  body/ByteArray

  constructor .status-code .headers .body:
