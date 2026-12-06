// Example: ESP32 running native ACMEv2 (`dns-01`) directly against Let's Encrypt
// using `cert-provider-for-toit` (or `lancert.dev`) as the DNS challenge provider.

import acme show AcmeClient AcmeDnsCredentials AcmeDnsProvider
import crypto.rsa
import http
import net
import system.storage

API-BASE ::= "https://iot-cert.hexe.monster"
ADMIN-TOKEN ::= "replace-with-admin-token"

main:
  network := net.open
  local-ip := network.address.stringify

  bucket := storage.Bucket.open "flash:toit-acme/state"
  creds-map := bucket.get "creds"
  creds/AcmeDnsCredentials := ?
  if creds-map:
    creds = AcmeDnsCredentials.from-map (creds-map as Map)
  else:
    creds = AcmeDnsProvider.register
        --api-base=API-BASE
        --ip=local-ip
        --admin-token=ADMIN-TOKEN
        --wildcard=false
        --network=network
    bucket["creds"] = creds.to-map

  dns-provider := AcmeDnsProvider --api-base=API-BASE --credentials=creds --network=network
  // Optional if using cert-provider-for-toit and IP changed:
  dns-provider.update-ip --ip=local-ip

  acme-client := AcmeClient
      --directory-url=AcmeClient.LETS-ENCRYPT-STAGING
      --network=network

  issued := acme-client.obtain-lan-certificate
      --hostname=creds.hostname
      --wildcard=false
      --dns-provider=dns-provider
      --cert-key=(rsa.RsaKey.generate --bits=2048)

  tls-cert := issued.to-tls-certificate
  tcp-socket := network.tcp-listen 443
  server := http.Server.tls --max-tasks=4 --certificate=tls-cert
  print "Serving HTTPS on https://$creds.hostname ($local-ip)"
  server.listen tcp-socket:: | req/http.RequestIncoming writer/http.ResponseWriter |
    writer.headers.set "Content-Type" "text/plain"
    writer.out.write "Hello from native ACME on $creds.hostname\n"
    writer.close
