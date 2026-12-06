// Copyright (C) 2026 Contributors.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import cert-service show CertificateInfo CertificateServiceProviderBase
import crypto.rsa
import net

import .acme show AcmeClient
import .dns-provider show AcmeDnsCredentials
import .store show AcmeManager AcmeStore BucketAcmeStore

/**
Background Toit service container daemon wrapping $AcmeManager.

Exposes the shared `cert-service` IPC interface so consumer containers on the ESP32
can retrieve and watch for ACMEv2-issued TLS certificates without importing HTTP,
ACME, or root CA stacks.
*/
class AcmeServiceDaemon extends CertificateServiceProviderBase:
  store/AcmeStore
  directory-url_/string?
  api-base_/string?
  wildcard_/bool?
  renew-before_/Duration?
  propagation-delay_/Duration?
  local-ip-override_/string?
  supports-ip-update_/bool
  root-certificates_/List
  install-common-roots_/bool
  cert-key-factory_/Lambda?

  constructor
      --.store=(BucketAcmeStore)
      --directory-url/string?=null
      --api-base/string?=null
      --wildcard/bool?=null
      --renew-before/Duration?=(Duration --h=(30 * 24))
      --propagation-delay/Duration?=(Duration --s=5)
      --local-ip-override/string?=null
      --supports-ip-update/bool=true
      --root-certificates/List=[]
      --install-common-roots/bool=true
      --cert-key-factory/Lambda?=null:
    directory-url_ = directory-url
    api-base_ = api-base
    wildcard_ = wildcard
    renew-before_ = renew-before
    propagation-delay_ = propagation-delay
    local-ip-override_ = local-ip-override
    supports-ip-update_ = supports-ip-update
    root-certificates_ = root-certificates
    install-common-roots_ = install-common-roots
    cert-key-factory_ = cert-key-factory
    super "acme-cert-daemon" --major=1 --minor=0

  effective-directory-url_ -> string:
    if directory-url_: return directory-url_
    cfg := store.get-config
    if cfg:
      d := cfg.get "directory_url"
      if d: return d as string
    return AcmeClient.LETS-ENCRYPT-PRODUCTION

  effective-api-base_ -> string?:
    if api-base_: return api-base_
    cfg := store.get-config
    if cfg:
      b := cfg.get "api_base"
      if b: return b as string
    return null

  effective-wildcard_ -> bool:
    if wildcard_ != null: return wildcard_ as bool
    cfg := store.get-config
    if cfg:
      w := cfg.get "wildcard"
      if w != null: return w as bool
    return false

  effective-renew-before_ -> Duration:
    cfg := store.get-config
    if cfg:
      s := cfg.get "renew_before_s"
      if s != null: return Duration --s=(s as int)
    return renew-before_ or (Duration --h=(30 * 24))

  effective-propagation-delay_ -> Duration:
    cfg := store.get-config
    if cfg:
      s := cfg.get "propagation_delay_s"
      if s != null: return Duration --s=(s as int)
    return propagation-delay_ or (Duration --s=5)

  configured-check-interval -> Duration:
    cfg := store.get-config
    if cfg:
      s := cfg.get "check_interval_s"
      if s != null: return Duration --s=(s as int)
    return Duration --h=12

  load-initial -> CertificateInfo?:
    cert := store.get-certificate
    if not cert: return null
    if Time.now.s-since-epoch >= cert.expires-at: return null
    return cert

  is-configured -> bool:
    base := effective-api-base_
    if not base: return false
    if store.get-dns-credentials: return true
    cfg := store.get-config
    if cfg and (cfg.get "admin_token" or cfg.get "open_registration" == true):
      return true
    return false

  apply-config config/Map -> none:
    merged := {:}
    existing := store.get-config
    if existing:
      existing.do: | k v | merged[k] = v
    config.do: | k v | merged[k] = v

    creds-raw := config.get "dns_credentials"
    if creds-raw:
      store.set-dns-credentials (AcmeDnsCredentials.from-map (creds-raw as Map))
      merged.remove "dns_credentials"
      merged.remove "admin_token"

    store.set-config merged

  perform-sync --force-renew/bool=false -> CertificateInfo:
    base := effective-api-base_
    if not base: throw "ACME_DAEMON_NOT_CONFIGURED"

    cfg := store.get-config
    admin-token/string? := cfg ? (cfg.get "admin_token") : null
    contact-emails/List := cfg ? ((cfg.get "contact_emails") or []) : []
    ip-override/string? := local-ip-override_ or (cfg ? (cfg.get "ip") : null)
    supports-upd := cfg and (cfg.contains "supports_ip_update")
        ? (cfg["supports_ip_update"] as bool)
        : supports-ip-update_

    current-ip := ip-override
    if not current-ip:
      network := net.open
      try:
        current-ip = network.address.stringify
      finally:
        network.close

    cert-key/rsa.RsaKeyPair? := cert-key-factory_ ? (cert-key-factory_.call as rsa.RsaKeyPair) : null

    manager := AcmeManager
        --store=store
        --api-base=base
        --directory-url=effective-directory-url_
        --contact-emails=contact-emails
        --supports-ip-update=supports-upd
        --root-certificates=root-certificates_
        --install-common-roots=install-common-roots_

    info := manager.ensure-certificate
        --current-ip=current-ip
        --wildcard=effective-wildcard_
        --renew-before=effective-renew-before_
        --force-renew=force-renew
        --propagation-delay=effective-propagation-delay_
        --admin-token=admin-token
        --cert-key=cert-key

    // Drop any one-time admin_token once DNS credentials have been persisted.
    if admin-token and store.get-dns-credentials and cfg:
      cleaned := cfg.copy
      cleaned.remove "admin_token"
      store.set-config cleaned

    return info
