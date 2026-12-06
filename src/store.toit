// Copyright (C) 2026 Contributors.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import cert-service show CertificateInfo
import crypto.rsa
import net
import system.storage

import .acme show AcmeClient rsa-key-pair-from-private-der
import .dns-provider show AcmeDnsCredentials AcmeDnsProvider

/**
Persistence interface for ACME account credentials, DNS credentials, daemon config,
and cached certificate/key bundles.
*/
interface AcmeStore:
  get-config -> Map?
  set-config config/Map -> none

  get-account-key-der -> ByteArray?
  get-account-url -> string?
  set-account --key-der/ByteArray --account-url/string? -> none

  get-dns-credentials -> AcmeDnsCredentials?
  set-dns-credentials creds/AcmeDnsCredentials -> none

  get-certificate -> CertificateInfo?
  set-certificate info/CertificateInfo -> none
  update-certificate-ip ip/string --wildcard/bool?=null -> CertificateInfo?

  clear -> none

/**
Flash-backed persistence using Toit's `system.storage.Bucket`.
Splits `cfg`, `acct`, `dns`, `meta`, `cert`, and `key` into separate NVS keys
so DHCP IP updates only rewrite ~80 bytes in `meta`.
*/
class BucketAcmeStore implements AcmeStore:
  static DEFAULT-PATH ::= "flash:toit-acme/state"
  static KEY-CONFIG_  ::= "cfg"
  static KEY-ACCT_    ::= "acct"
  static KEY-DNS_     ::= "dns"
  static KEY-META_    ::= "meta"
  static KEY-CERT_    ::= "cert"
  static KEY-KEY_     ::= "key"

  bucket_/storage.Bucket

  constructor --path/string=DEFAULT-PATH:
    bucket_ = storage.Bucket.open path

  get-config -> Map?:
    raw := bucket_.get KEY-CONFIG_
    if not raw: return null
    return raw as Map

  set-config config/Map -> none:
    bucket_[KEY-CONFIG_] = config

  get-account-key-der -> ByteArray?:
    raw := bucket_.get KEY-ACCT_
    if not raw: return null
    val := (raw as Map).get "key_der"
    if not val: return null
    return val as ByteArray

  get-account-url -> string?:
    raw := bucket_.get KEY-ACCT_
    if not raw: return null
    url := (raw as Map).get "account_url"
    if not url: return null
    return url as string

  set-account --key-der/ByteArray --account-url/string? -> none:
    data := { "key_der": key-der }
    if account-url: data["account_url"] = account-url
    bucket_[KEY-ACCT_] = data

  get-dns-credentials -> AcmeDnsCredentials?:
    raw := bucket_.get KEY-DNS_
    if not raw: return null
    return AcmeDnsCredentials.from-map (raw as Map)

  set-dns-credentials creds/AcmeDnsCredentials -> none:
    bucket_[KEY-DNS_] = creds.to-map

  get-certificate -> CertificateInfo?:
    meta := bucket_.get KEY-META_
    cert := bucket_.get KEY-CERT_
    key := bucket_.get KEY-KEY_
    if not meta or not cert or not key: return null
    m := meta as Map
    return CertificateInfo
        --hostname=(m["hostname"] as string)
        --cert-pem=(cert as string)
        --key-pem=(key as string)
        --expires-at=(m["expires_at"] as int)
        --wildcard=(m["wildcard"] as bool)
        --ip=(m["ip"] as string)

  set-certificate info/CertificateInfo -> none:
    bucket_[KEY-META_] = {
      "hostname": info.hostname,
      "expires_at": info.expires-at,
      "wildcard": info.wildcard,
      "ip": info.ip,
    }
    bucket_[KEY-CERT_] = info.cert-pem
    bucket_[KEY-KEY_] = info.key-pem

  update-certificate-ip ip/string --wildcard/bool?=null -> CertificateInfo?:
    existing := get-certificate
    if not existing: return null
    next-wildcard := wildcard == null ? existing.wildcard : wildcard
    if existing.ip == ip and existing.wildcard == next-wildcard:
      return existing
    bucket_[KEY-META_] = {
      "hostname": existing.hostname,
      "expires_at": existing.expires-at,
      "wildcard": next-wildcard,
      "ip": ip,
    }
    return CertificateInfo
        --hostname=existing.hostname
        --cert-pem=existing.cert-pem
        --key-pem=existing.key-pem
        --expires-at=existing.expires-at
        --wildcard=next-wildcard
        --ip=ip

  clear -> none:
    bucket_.remove KEY-CONFIG_
    bucket_.remove KEY-ACCT_
    bucket_.remove KEY-DNS_
    bucket_.remove KEY-META_
    bucket_.remove KEY-CERT_
    bucket_.remove KEY-KEY_

  close -> none:
    bucket_.close

/**
In-memory $AcmeStore for tests and ephemeral runs.
*/
class MemoryAcmeStore implements AcmeStore:
  config_/Map? := null
  account-key-der_/ByteArray? := null
  account-url_/string? := null
  dns-creds_/AcmeDnsCredentials? := null
  cert_/CertificateInfo? := null
  meta-write-count/int := 0
  full-cert-write-count/int := 0

  constructor --config/Map?=null --dns-credentials/AcmeDnsCredentials?=null:
    config_ = config
    dns-creds_ = dns-credentials

  get-config -> Map?: return config_
  set-config config/Map -> none: config_ = config
  get-account-key-der -> ByteArray?: return account-key-der_
  get-account-url -> string?: return account-url_

  set-account --key-der/ByteArray --account-url/string? -> none:
    account-key-der_ = key-der
    account-url_ = account-url

  get-dns-credentials -> AcmeDnsCredentials?: return dns-creds_
  set-dns-credentials creds/AcmeDnsCredentials -> none: dns-creds_ = creds
  get-certificate -> CertificateInfo?: return cert_

  set-certificate info/CertificateInfo -> none:
    full-cert-write-count++
    cert_ = info

  update-certificate-ip ip/string --wildcard/bool?=null -> CertificateInfo?:
    if not cert_: return null
    next-wildcard := wildcard == null ? cert_.wildcard : wildcard
    meta-write-count++
    cert_ = CertificateInfo
        --hostname=cert_.hostname
        --cert-pem=cert_.cert-pem
        --key-pem=cert_.key-pem
        --expires-at=cert_.expires-at
        --wildcard=next-wildcard
        --ip=ip
    return cert_

  clear -> none:
    config_ = null
    account-key-der_ = null
    account-url_ = null
    dns-creds_ = null
    cert_ = null

/**
High-level ACME certificate lifecycle manager usable both directly in a single-container
app and inside `AcmeServiceDaemon`.

Reuses persisted ACME account keys across restarts, generates RSA keys before opening
network sockets to minimize peak ESP32 heap, and updates DNS IPs without re-issuing valid certs.
*/
class AcmeManager:
  store/AcmeStore
  directory-url/string
  api-base/string
  contact-emails/List
  supports-ip-update/bool
  root-certificates/List
  install-common-roots/bool

  constructor
      --.store
      --.api-base
      --.directory-url=AcmeClient.LETS-ENCRYPT-PRODUCTION
      --.contact-emails=[]
      --.supports-ip-update=true
      --.root-certificates=[]
      --.install-common-roots=true:

  ensure-certificate -> CertificateInfo
      --current-ip/string
      --wildcard/bool=false
      --renew-before/Duration=(Duration --h=(30 * 24))
      --force-renew/bool=false
      --propagation-delay/Duration=(Duration --s=5)
      --admin-token/string?=null
      --cert-key/rsa.RsaKeyPair?=null:
    creds := store.get-dns-credentials
    now-s := Time.now.s-since-epoch
    cached := store.get-certificate

    if not force-renew and creds and cached:
      not-expiring-soon := now-s < cached.expires-at - renew-before.in-s
      wildcard-satisfied := (not wildcard) or cached.wildcard
      if not-expiring-soon and wildcard-satisfied:
        if cached.ip != current-ip:
          if supports-ip-update:
            network := net.open
            dns := AcmeDnsProvider
                --api-base=api-base
                --credentials=creds
                --network=network
                --root-certificates=root-certificates
                --install-common-roots=install-common-roots
            try:
              dns.update-ip --ip=current-ip --wildcard=(wildcard ? true : null)
            finally:
              dns.close
              network.close
            return (store.update-certificate-ip current-ip) as CertificateInfo
          else:
            // Pure lancert.dev fallback: IP changed and cannot be updated in-place -> re-register below.
            creds = null
        else:
          return cached

    // Generate/load RSA keys BEFORE opening network/TLS sockets to minimize peak ESP32 heap.
    account-key-der := store.get-account-key-der
    account-key/rsa.RsaKeyPair := ?
    if account-key-der:
      account-key = rsa-key-pair-from-private-der account-key-der
    else:
      account-key = rsa.RsaKey.generate --bits=2048
      store.set-account --key-der=account-key.private-key.der --account-url=null

    leaf-key := cert-key ? cert-key : (rsa.RsaKey.generate --bits=2048)

    network := net.open
    dns/AcmeDnsProvider? := null
    acme/AcmeClient? := null
    try:
      if not creds:
        creds = AcmeDnsProvider.register
            --api-base=api-base
            --ip=current-ip
            --admin-token=admin-token
            --wildcard=wildcard
            --network=network
            --root-certificates=root-certificates
            --install-common-roots=install-common-roots
        store.set-dns-credentials creds
      else if cached and cached.ip != current-ip and supports-ip-update:
        dns-tmp := AcmeDnsProvider
            --api-base=api-base
            --credentials=creds
            --network=network
            --root-certificates=root-certificates
            --install-common-roots=install-common-roots
        try:
          dns-tmp.update-ip --ip=current-ip --wildcard=(wildcard ? true : null)
        finally:
          dns-tmp.close

      dns = AcmeDnsProvider
          --api-base=api-base
          --credentials=creds
          --network=network
          --root-certificates=root-certificates
          --install-common-roots=install-common-roots

      acme = AcmeClient
          --directory-url=directory-url
          --account-key=account-key
          --account-url=store.get-account-url
          --network=network
          --root-certificates=root-certificates
          --install-common-roots=install-common-roots

      acme.ensure-account --contact-emails=contact-emails
      store.set-account
          --key-der=account-key.private-key.der
          --account-url=acme.account-url

      issued := acme.obtain-lan-certificate
          --hostname=creds.hostname
          --wildcard=wildcard
          --dns-provider=dns
          --cert-key=leaf-key
          --propagation-delay=propagation-delay

      info := issued.to-certificate-info
          --hostname=creds.hostname
          --wildcard=wildcard
          --ip=current-ip
      store.set-certificate info
      return info
    finally:
      if acme: acme.close
      if dns: dns.close
      network.close
