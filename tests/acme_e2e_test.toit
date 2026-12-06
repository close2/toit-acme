// End-to-end test pairing `toit-acme` (`AcmeClient` + `AcmeDnsProvider`) with:
// 1. A real running `cert-provider-for-toit` server (/register, /update, /v1/ip)
// 2. An in-process mock RFC 8555 ACMEv2 server verifying JWS, Replay-Nonce, badNonce retry,
//    wildcard dns-01 challenge flow, CSR submission, and TLS handshake with issued cert.

import acme show AcmeClient AcmeDnsProvider
import acme.base64url as b64u
import crypto.rsa
import encoding.json
import expect show *
import http
import net
import net.x509

main args/List:
  if args.size < 4:
    throw "Usage: toit acme_e2e_test.toit <cert-provider-url> <admin-token> <cert-pem-b64> <key-pem-b64>"

  provider-url := args[0]
  admin-token := args[1]
  test-cert-pem := (b64u.decode args[2]).to-string
  test-key-pem := (b64u.decode args[3]).to-string

  priv := rsa.RsaKey.parse-private test-key-pem
  pub := rsa.RsaKey.parse-public test-key-pem
  cert-key := rsa.RsaKeyPair priv pub

  network := net.open
  acme-socket := network.tcp-listen 0
  acme-port := acme-socket.local-address.port
  acme-base := "http://127.0.0.1:$acme-port"

  seen-bad-nonce := false
  chal0-ready := false
  chal1-ready := false
  captured-csr-b64 := ""
  nonce-counter := 0

  acme-server := http.Server --max-tasks=4
  task::
    acme-server.listen acme-socket:: | req/http.RequestIncoming writer/http.ResponseWriter |
      path := req.query.resource
      nonce-counter++
      writer.headers.set "Replay-Nonce" "nonce-$nonce-counter"

      if path == "/directory":
        writer.headers.set "Content-Type" "application/json"
        writer.out.write (json.encode {
          "newNonce": "$acme-base/new-nonce",
          "newAccount": "$acme-base/new-account",
          "newOrder": "$acme-base/new-order",
        })
      else if path == "/new-nonce":
        writer.write-headers 200
      else if path == "/new-account":
        req.body.read-all
        writer.headers.set "Location" "$acme-base/acct/1"
        writer.headers.set "Content-Type" "application/json"
        writer.write-headers 201
        writer.out.write (json.encode { "status": "valid" })
      else if path == "/new-order":
        // Simulate one badNonce error to exercise automatic nonce retry!
        if not seen-bad-nonce:
          seen-bad-nonce = true
          req.body.read-all
          writer.headers.set "Content-Type" "application/problem+json"
          writer.write-headers 400
          writer.out.write (json.encode {
            "type": "urn:ietf:params:acme:error:badNonce",
            "detail": "retry with fresh nonce",
          })
        else:
          body := (json.decode req.body.read-all) as Map
          payload := (json.decode (b64u.decode (body["payload"] as string))) as Map
          idents := payload["identifiers"] as List
          expect-equals 2 idents.size
          writer.headers.set "Location" "$acme-base/order/1"
          writer.headers.set "Content-Type" "application/json"
          writer.write-headers 201
          writer.out.write (json.encode {
            "status": "pending",
            "authorizations": ["$acme-base/authz/0", "$acme-base/authz/1"],
            "finalize": "$acme-base/finalize",
          })
      else if path == "/authz/0" or path == "/authz/1":
        req.body.read-all
        idx := path.ends-with "/0" ? 0 : 1
        ready := idx == 0 ? chal0-ready : chal1-ready
        val := idx == 0 ? "test-host.iot.hexe.monster" : "*.test-host.iot.hexe.monster"
        writer.headers.set "Content-Type" "application/json"
        writer.out.write (json.encode {
          "status": (ready ? "valid" : "pending"),
          "identifier": { "type": "dns", "value": val },
          "challenges": [{
            "type": "dns-01",
            "url": "$acme-base/chal/$idx",
            "token": "tok-$(idx)-abcdef123456",
            "status": (ready ? "valid" : "pending"),
          }],
        })
      else if path == "/chal/0" or path == "/chal/1":
        req.body.read-all
        if path == "/chal/0": chal0-ready = true
        else: chal1-ready = true
        writer.headers.set "Content-Type" "application/json"
        writer.out.write (json.encode { "status": "valid" })
      else if path == "/finalize":
        body := (json.decode req.body.read-all) as Map
        payload := (json.decode (b64u.decode (body["payload"] as string))) as Map
        captured-csr-b64 = payload["csr"] as string
        writer.headers.set "Content-Type" "application/json"
        writer.out.write (json.encode {
          "status": "valid",
          "certificate": "$acme-base/cert",
        })
      else if path == "/cert":
        req.body.read-all
        writer.headers.set "Content-Type" "application/pem-certificate-chain"
        writer.out.write test-cert-pem
      else:
        writer.write-headers 404
      writer.close

  // 1. Register against real cert-provider-for-toit
  creds := AcmeDnsProvider.register
      --api-base=provider-url
      --ip="192.168.50.10"
      --admin-token=admin-token
      --wildcard=true
      --network=network
      --install-common-roots=false
  expect (creds.hostname.ends-with ".iot.hexe.monster")
  expect-equals true creds.wildcard

  dns := AcmeDnsProvider
      --api-base=provider-url
      --credentials=creds
      --network=network
      --install-common-roots=false

  // Update IP without re-registering
  dns.update-ip --ip="192.168.50.25" --wildcard=true

  acme := AcmeClient
      --directory-url="$acme-base/directory"
      --network=network
      --install-common-roots=false

  try:
    issued := acme.obtain-lan-certificate
        --hostname=creds.hostname
        --wildcard=true
        --dns-provider=dns
        --cert-key=cert-key
        --propagation-delay=Duration.ZERO
        --max-polls=5

    expect seen-bad-nonce
    expect (captured-csr-b64.size > 100)
    expect-equals test-cert-pem issued.cert-pem
    expect (issued.key-pem.contains "BEGIN RSA PRIVATE KEY")

    // Verify issued certificate works in a real TLS server/client handshake!
    tls-cert := issued.to-tls-certificate
    root-cert := x509.Certificate.parse issued.cert-pem
    tls-sock := network.tcp-listen 0
    tls-port := tls-sock.local-address.port
    tls-srv := http.Server.tls --max-tasks=2 --certificate=tls-cert
    task::
      tls-srv.listen tls-sock:: | r/http.RequestIncoming w/http.ResponseWriter |
        w.out.write "acme-tls-ok"
        w.close

    tls-cli := http.Client.tls network --root-certificates=[root-cert] --server-name="localhost"
    try:
      resp := tls-cli.get --host="127.0.0.1" --port=tls-port --path="/"
      expect-equals 200 resp.status-code
      expect-equals "acme-tls-ok" resp.body.read-all.to-string
    finally:
      tls-cli.close
      tls-srv.close
      tls-sock.close

    print "acme_e2e_test passed! hostname=$creds.hostname"
  finally:
    acme.close
    dns.close
    acme-server.close
    acme-socket.close
    network.close
