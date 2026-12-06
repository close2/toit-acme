// Provisioning helper for `acme-daemon` container.
//
// Usage (push pre-registered acme-dns / lancert credentials):
//   jag run tools/provision.toit -- --api-base=https://iot-cert.hexe.monster --hostname=<HOST> --username=<UUID> --password=<PASS> --subdomain=<SLUG> --fulldomain=<CHAL>
//
// Or register on-device against cert-provider-for-toit with a one-time admin token:
//   jag run tools/provision.toit -- --api-base=https://iot-cert.hexe.monster --admin-token=<ADMIN_TOKEN> --ip=192.168.1.50 [--staging] [--wildcard]

import acme show AcmeClient AcmeDnsCredentials BucketAcmeStore
import cert-service show CertificateServiceClient

main args/List:
  api-base/string? := null
  directory-url := AcmeClient.LETS-ENCRYPT-PRODUCTION
  admin-token/string? := null
  ip/string? := null
  wildcard := false
  supports-ip-update := true

  hostname/string? := null
  username/string? := null
  password/string? := null
  subdomain/string? := null
  fulldomain/string? := null

  args.do: | arg/string |
    if arg.starts-with "--api-base=": api-base = arg[11..]
    else if arg.starts-with "--directory-url=": directory-url = arg[16..]
    else if arg == "--staging": directory-url = AcmeClient.LETS-ENCRYPT-STAGING
    else if arg.starts-with "--admin-token=": admin-token = arg[14..]
    else if arg.starts-with "--ip=": ip = arg[5..]
    else if arg == "--wildcard": wildcard = true
    else if arg == "--no-ip-update": supports-ip-update = false
    else if arg.starts-with "--hostname=": hostname = arg[11..]
    else if arg.starts-with "--username=": username = arg[11..]
    else if arg.starts-with "--password=": password = arg[11..]
    else if arg.starts-with "--subdomain=": subdomain = arg[12..]
    else if arg.starts-with "--fulldomain=": fulldomain = arg[13..]

  has-creds := hostname and username and password and subdomain and fulldomain
  if not api-base or (not has-creds and not admin-token):
    throw "Required: --api-base=<URL> and either (--hostname/--username/--password/--subdomain/--fulldomain) or --admin-token=<ADMIN_TOKEN>"

  cfg := {
    "api_base": api-base,
    "directory_url": directory-url,
    "wildcard": wildcard,
    "supports_ip_update": supports-ip-update,
  }
  if admin-token: cfg["admin_token"] = admin-token
  if ip: cfg["ip"] = ip
  if has-creds:
    cfg["dns_credentials"] = (AcmeDnsCredentials
        --hostname=hostname
        --username=username
        --password=password
        --subdomain=subdomain
        --fulldomain=fulldomain
        --wildcard=wildcard).to-map

  client := (CertificateServiceClient).open --timeout=(Duration --s=2) --if-absent=: null
  if client:
    try:
      client.configure cfg
      print "Configured running acme-daemon container; waiting for initial certificate..."
      info := client.get-certificate --wait=true
      if info:
        print "Issued ACME certificate for https://$info.hostname ($info.ip)"
    finally:
      client.close
  else:
    store := BucketAcmeStore
    if has-creds:
      store.set-dns-credentials (AcmeDnsCredentials.from-map (cfg["dns_credentials"] as Map))
      cfg.remove "dns_credentials"
      cfg.remove "admin_token"
    store.set-config cfg
    store.close
    print "Saved configuration directly to flash bucket ($BucketAcmeStore.DEFAULT-PATH)."
