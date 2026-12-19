# TLS test fixtures — NOT secrets

Self-signed test-only PKI for the `net` TLS server/client round-trip tests.
Generated once with openssl (P-256, 25-year validity so CI never rots):

- `ca.pem` / `ca.key` — the throwaway test CA (kept so future fixtures can be
  minted from the same root).
- `server.pem` / `server.key` — server identity, SANs `localhost`, `127.0.0.1`,
  `::1`, `extendedKeyUsage = serverAuth`.
- `client.pem` / `client.key` — client (mTLS) identity, `clientAuth`.
- `ca2.pem` / `ca2.key` + `server2.pem` / `server2.key` — a SECOND, unrelated
  PKI (same recipe, same SANs) for the live-rotation test: an acceptor built
  from paths starts serving identity 1 and must serve identity 2 after the
  files are swapped in place, with no rebind.

- `wimse-ca.pem` / `wimse-ca.key` — a WIMSE trust domain's CA (`td.example`),
  for Workload Identity Certificates (draft-ietf-wimse-mutual-tls).
- `wic.pem` / `wic.key` — a Workload Identity Certificate from it: one URI
  SAN, `spiffe://td.example/agents/tls`, `clientAuth`.
- `wic-two-uris.pem` / `wic-two-uris.key` — the same CA's certificate with two
  URI SANs, which mutual-tls refuses.

- `cosign/p256.sigstore.json` — the bundle cosign 3.1.6 stored for
  `cosign sign --key` over a test artifact, and `cosign/p256.pub`, the public
  key. The private key was not kept, and the signature is in no public log.

These keys protect nothing: they are committed test data, valid only against
this CA, used exclusively on loopback in tests. Do not use outside tests.
