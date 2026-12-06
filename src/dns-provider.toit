// Copyright (C) 2026 Contributors.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import certificate-roots
import encoding.json
import http
import net

/**
Interface for ACMEv2 `dns-01` challenge providers.
*/
interface DnsChallengeProvider:
  present --domain/string --txt-digest/string -> none
  cleanup --domain/string --txt-digest/string -> none

/**
Credentials returned by `lancert.dev`, `acme-dns`, or `cert-provider-for-toit`.
*/
class AcmeDnsCredentials:
  hostname/string
  username/string
  password/string
  subdomain/string
  fulldomain/string
  wildcard/bool

  constructor
      --.hostname
      --.username
      --.password
      --.subdomain
      --.fulldomain
      --.wildcard=false:

  to-map -> Map:
    return {
      "hostname": hostname,
      "username": username,
      "password": password,
      "subdomain": subdomain,
      "fulldomain": fulldomain,
      "wildcard": wildcard,
    }

  static from-map data/Map -> AcmeDnsCredentials:
    return AcmeDnsCredentials
        --hostname=data["hostname"]
        --username=data["username"]
        --password=data["password"]
        --subdomain=data["subdomain"]
        --fulldomain=data["fulldomain"]
        --wildcard=(data.get "wildcard" --if-absent=: false)

/**
`DnsChallengeProvider` implementation compatible with `lancert.dev`, `acme-dns`,
and `cert-provider-for-toit`.
*/
class AcmeDnsProvider implements DnsChallengeProvider:
  api-base/string
  credentials/AcmeDnsCredentials
  network_/net.Client
  http-client_/http.Client
  owns-network_/bool

  static common-roots-installed_/bool := false

  constructor --.api-base --.credentials
      --network/net.Client?=null
      --root-certificates/List=[]
      --install-common-roots/bool=true:
    api-base = api-base.trim --right "/"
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

  /**
  Registers a private IP with `lancert.dev` or `cert-provider-for-toit` and returns
  one-time $AcmeDnsCredentials.
  */
  static register -> AcmeDnsCredentials
      --api-base/string
      --ip/string
      --admin-token/string?=null
      --wildcard/bool=false
      --network/net.Client?=null
      --root-certificates/List=[]
      --install-common-roots/bool=true:
    base := api-base.trim --right "/"
    if install-common-roots and not common-roots-installed_:
      certificate-roots.install-common-trusted-roots
      common-roots-installed_ = true
    owns-net := network == null
    net-client := network ? network : net.open
    http-client := http.Client net-client --root-certificates=root-certificates
    try:
      headers := http.Headers
      if admin-token:
        headers.set "Authorization" "Bearer $admin-token"
      // Use POST /register/<ip> for universal compatibility with lancert.dev and cert-provider
      query := wildcard ? "?wildcard=true" : ""
      resp := http-client.request http.POST #[]
          --uri="$base/register/$ip$query"
          --headers=headers
      bytes := resp.body.read-all
      if resp.status-code != 200 and resp.status-code != 201:
        throw "ACME_DNS_REGISTER_FAILED: HTTP $resp.status-code $(bytes.to-string-non-throwing)"
      return AcmeDnsCredentials.from-map ((json.decode bytes) as Map)
    finally:
      http-client.close
      if owns-net:
        net-client.close

  present --domain/string --txt-digest/string -> none:
    headers := http.Headers
    headers.set "X-Api-User" credentials.username
    headers.set "X-Api-Key" credentials.password
    payload := json.encode {
      "subdomain": credentials.subdomain,
      "txt": txt-digest,
    }
    resp := http-client_.request http.POST payload
        --uri="$api-base/update"
        --headers=headers
        --content-type="application/json"
    bytes := resp.body.read-all
    if resp.status-code != 200:
      throw "ACME_DNS_UPDATE_FAILED: HTTP $resp.status-code $(bytes.to-string-non-throwing)"

  cleanup --domain/string --txt-digest/string -> none:
    // acme-dns / lancert.dev overwrites TXT records on next challenge; no delete endpoint exists.

  /**
  Updates the LAN IP (and optionally wildcard A/AAAA record) on `cert-provider-for-toit`
  without re-registering a new hostname.
  */
  update-ip --ip/string --wildcard/bool?=null -> none:
    headers := http.Headers
    headers.set "X-Api-User" credentials.username
    headers.set "X-Api-Key" credentials.password
    body := { "ip": ip }
    if wildcard != null: body["wildcard"] = wildcard
    resp := http-client_.request http.PUT (json.encode body)
        --uri="$api-base/v1/ip"
        --headers=headers
        --content-type="application/json"
    bytes := resp.body.read-all
    if resp.status-code != 200:
      throw "ACME_DNS_IP_UPDATE_FAILED: HTTP $resp.status-code $(bytes.to-string-non-throwing)"
