# RFC 0060: WIMSE — agentd as a workload with its own identity

**Status:** P1–P4 built 2026-12-09; the guide is [`docs/wimse.md`](../docs/wimse.md). Where the build differs from this text, §11 says how and why. Accepted 2026-12-09: the user took D1 (both proofs), D2 (everywhere), D3 (signed responses both ways) as recommended, and D5 (b): the WIT also comes from the SPIFFE Workload API. D4 was not asked (question limit) and is built as recommended (a).
**Author:** Andrii Tsok (drafted with Claude)
**Date:** 2026-12-09
**Builds on:** RFC 0031 (endpoint auth: `spiffe`, mTLS), RFC 0044 (inbound
tokens, principals by certificate), RFC 0058 (the listener's caller auth,
assertion JWTs), RFC 0054 (workflow nodes for new capabilities)

agentd paths are relative to `crates/agentd/src` unless they start with
`crates/`, `docs/` or `rfcs/`.

## 1. Summary

The IETF WIMSE working group (Workload Identity in Multi System
Environments, charter `charter-ietf-wimse-01`) standardises how one
running workload proves *which workload it is* to another over HTTP,
across hops and trust boundaries. agentd is exactly such a workload, as a
caller (to MCP servers, A2A peers, HTTP endpoints, model providers) and
as a callee (its A2A listener, the AG-UI door, webhooks). This RFC makes
agentd a WIMSE workload on both sides.

The drafts read for it (all Internet-Drafts, work in progress):

| Draft | Rev, date | State | What agentd takes |
|---|---|---|---|
| draft-ietf-wimse-http-signature | -09, 2026-11-20 | **submitted to the IESG** (Proposed Standard, AD evaluation) | the default proof: an RFC 9421 profile |
| draft-ietf-wimse-workload-creds | -03, 2026-10-30 | WG document | the Workload Identity Token (WIT) and certificate (WIC) |
| draft-ietf-wimse-identifier | -04, 2026-10-23 | WG document | the Workload Identifier URI and how to compare it |
| draft-ietf-wimse-wpt | -02, 2026-08-27 | WG document | the second proof: a Workload Proof Token in `Authorization: WPT` |
| draft-ietf-wimse-mutual-tls | -03, 2026-10-24 | WG document | the certificate rules for mTLS |
| draft-ietf-wimse-arch | -09, 2026-11-16 | WG document (informational) | the model: trust domains, scoped trust anchors |
| draft-ietf-wimse-workload-identity-practices | -09, 2026-11-23 | IESG evaluation (informational) | how credentials reach a workload (files, rotation) |
| draft-ietf-wimse-aims | -01, 2026-11-02 | WG document (informational) | an agent is a workload; the model never holds a credential |

agentd **does not issue** workload credentials: the WIT and its key come
from the platform (SPIRE's WIT-SVID, a mesh, an Identity Server), as the
architecture assigns that role. agentd *presents* its own and *verifies*
its callers'. No new crate: JWS, Ed25519 and ECDSA P-256 are on `ring`
(as `a2a/inbound.rs` and `aauth/` already do), and RFC 9421 is extended
from `aauth/sig.rs` (today a signer only) into a signer and a verifier.

## 2. The model in one page

- **Workload Identifier**: an absolute URI `scheme://trust-domain/path`,
  e.g. `spiffe://prod.example.com/agents/triage` or `wimse://…`. Its
  authority is the *trust domain*. No userinfo, port, query, fragment;
  no `.`/`..` segment (literal or percent-decoded); at least 2048 bytes
  supported. Compared as whole URIs after RFC 3986 §6.2.2 syntax
  normalisation, byte for byte; `%2F` stays encoded; never by path alone.
  (identifier §4.1–4.3, §7.1)
- **WIT**: a JWS-compact JWT, `typ: wit+jwt`, asymmetric `alg` (never
  `none`), `sub` = one Workload Identifier, `exp` required, `cnf.jwk` with
  a required `alg` (the key the proof is made with), `iss` recommended,
  `jti` if a deny-list is used. Sent in the `Workload-Identity-Token`
  header, bare. **Never a bearer token**: a WIT alone authenticates
  nothing. (creds §5.1, §5.1.1)
- **Trust anchors are per trust domain** and configured out of band: a
  WIT is verified only with the keys bound to the trust domain its `sub`
  names. `iss` is not a key-discovery hint; nothing is fetched because a
  token says so. (creds §3, §9.1; arch §3.1.1)
- **Proof of possession** in one of two forms:
  - **HTTP Message Signatures** (http-signature -09): RFC 9421 with tag
    `wimse-workload-to-workload`; covers `@method`, `@path`, `@query`
    (`?` when empty; CONNECT covers `@authority` instead), and when
    present `content-type`, `content-digest`, `authorization`,
    `txn-token`, `workload-identity-token`; parameters `created`,
    `expires` (minutes), `nonce` (≥ 64 bits, 96 recommended), `tag`,
    `wimse-aud`, optional `wimse-sign-response`; **no `keyid`, no `alg`**
    (the key and algorithm are the WIT's `cnf.jwk`). A body requires
    `Content-Digest` (RFC 9530). Exactly one signature with the tag, or
    the message is refused. Responses may be signed with the server's
    own WIT (`@status`, `workload-identity-token`, `content-type`,
    `content-digest`, `@method;req`, `@path;req`, `@query;req`, and
    `wimse-req-nonce` echoing the request's nonce); a request with
    `wimse-sign-response` must get one or a refusal.
  - **WPT** (wpt -02): a JWT, `typ: wpt+jwt`, signed by the `cnf` key,
    `alg` equal to `cnf.jwk.alg`, claims `aud` (target URI without
    query/fragment), short `exp`, `jti`, `wth` = b64url(SHA-256(WIT)),
    `tth` for a `Txn-Token`, `oth` for other context tokens; sent as
    `Authorization: WPT <jwt>`, so no bearer token rides along.
- **Errors**: an HTTP-signature failure of any kind is **400** with
  problem type `…#wimse-signature-invalid`, never saying which check
  failed; a WPT failure is **401** with `WWW-Authenticate: WPT`.
- **mTLS** (mutual-tls -03): the WIC has exactly one URI SAN, the
  Workload Identifier; its chain must validate to an anchor of *that*
  trust domain; DNS-name server checks still apply.
- **TLS** is required under both proofs (server-authenticated).

## 3. Configuration

One section names agentd's own identity and the trust domains it
accepts; endpoints and the listener refer to it. Secrets and key files
follow the usual forms (`{{secret-file:PATH}}`, a path read per use).

```yaml
wimse:
  # agentd's own credential, from the platform (SPIRE, a mesh, a sidecar).
  # Both files are re-read when they change (practices §3.1: written by
  # atomic rename; a failed read is retried, the last good pair kept).
  identity:
    wit_file: /run/wimse/wit.jwt        # the WIT
    key_file: /run/wimse/wit.key        # its cnf private key (JWK, or PKCS#8 PEM)
  # …or from the SPIFFE Workload API instead of files (D5):
  # identity:
  #   workload_api: {socket: unix:///run/spire/agent.sock, spiffe_id: …, hint: …}
  #   (socket defaults to SPIFFE_ENDPOINT_SOCKET)
  # The trust domains whose workloads may call agentd, each with its
  # anchors. A credential is checked against its own domain's anchors only.
  trust_domains:
    - name: prod.example.com            # the authority of the identifiers
      keys: /etc/wimse/prod.jwks.json   # WIT issuer keys (JWKS), out of band,
                                        # or `workload_api` (FetchWITBundles)
      ca_file: /etc/wimse/prod-ca.pem   # WIC anchors for mTLS (optional)
  audiences: [https://agent.example.com]  # what `wimse-aud` / `aud` may say
  proofs: [http-signature, wpt]          # accepted inbound (D1)
  max_skew: 60s
```

**Outbound**, a new endpoint auth kind wherever `auth:` is accepted
(`mcp.servers[]`, `a2a.peers[]`, `http.endpoints.<name>`,
`intelligence.endpoints[]`):

```yaml
mcp:
  servers:
    - name: inventory
      url: https://inventory.prod.example.com/mcp
      auth:
        kind: wimse
        proof: http-signature        # or wpt
        audience: https://inventory.prod.example.com/mcp  # default: the URL
        sign_response: true          # ask for, and require, a signed answer
```

`kind: wimse` uses `wimse.identity`; an endpoint may name its own
`wit_file`/`key_file` instead. Under `proof: wpt` the endpoint can carry
no other `Authorization` (refused at load); under `http-signature` an
`authorization` header from another layer is covered by the signature.

**Inbound**, a verified caller is a principal like any other, matched by
its Workload Identifier:

```yaml
a2a:
  principals:
    - id: billing
      match: {workload: "spiffe://prod.example.com/billing/*"}
      role: agent
```

`workload` is an explicit glob in operator policy (identifier §7.6 allows
pattern matching "when explicitly specified by policy"); the trust domain
is always matched whole and literally, the path by glob.

## 4. Outbound: agentd as the caller

Per request, for an endpoint with `kind: wimse`:

1. Read the current WIT and key (cached; reloaded when the files change).
   Refuse to send with an expired WIT (creds §9.5: a key is not used past
   its WIT's `exp`), log `wimse.identity.expired`, and surface it in
   health. Refuse a key whose JWK does not match `cnf.jwk`.
2. **http-signature**: compute `Content-Digest` (sha-256) for a body,
   then sign per §2 with `created = now`, `expires = now + 60 s`, a
   128-bit nonce, `wimse-aud` = the endpoint's audience, and
   `wimse-sign-response` when configured. Add `Workload-Identity-Token`.
   Algorithms: whatever `cnf.jwk.alg` names among Ed25519 (`Ed25519`,
   `EdDSA`) and ES256; anything else is refused at load.
3. **wpt**: mint a WPT (`aud`, `exp = now + 60 s`, 128-bit `jti`, `wth`,
   `tth`/`oth` when such headers are sent) and send `Authorization: WPT`.
4. With `sign_response`, verify the answer (§5's verifier, response
   profile, with `wimse-req-nonce` = our nonce) and treat a missing or bad
   signature as a transport failure. Otherwise an absent signature is
   accepted and a present one is still verified (http-signature §3.3).
5. Streams (SSE): the response *headers* are signed; with a streamed body
   no `Content-Digest` is possible, so a stream with `sign_response` is
   refused by the peer (`wimse-signed-response-unavailable`) — agentd
   then reports that, and `sign_response` is documented as for
   non-streaming calls.

The WIT and key never enter a model's context, a log line, a trace
attribute or a tool result (aims §8: "The Large Language Model MUST NOT
have access to an agent's credentials"); raw WPTs and signatures are
not logged (wpt §3.1.5).

## 5. Inbound: agentd as the callee

On the A2A listener (and so the AG-UI door and the operator surface) and
on webhooks, before any other processing (http-signature §3: nothing is
processed before the message is fully validated):

1. **Pick the proof**: a WIMSE-tagged signature, or `Authorization: WPT`.
   Both, or two tagged signatures → refused. Neither → the request falls
   through to the other caller-auth rules (mTLS, bearer, assertions)
   unchanged.
2. **The WIT**: one well-formed compact JWS; `typ` `wit+jwt`; `alg`
   asymmetric and allowed; `sub` a valid Workload Identifier (§2) whose
   trust domain is configured; signature valid under *that* domain's keys
   (`kid` only picks among them; `jku`/`jwk`/`x5u`/`x5c` never read;
   `crit` refused); `exp` (with `max_skew`); `cnf.jwk` present with `alg`.
3. **The proof**:
   - http-signature: required parameters present, `keyid`/`alg` absent,
     required components covered, window `created ≤ now ≤ expires` (+
     skew) and `expires − created` ≤ 5 min, `wimse-aud` exactly one of
     `wimse.audiences` (simple string comparison; never derived from
     `Host`), algorithm from `cnf.jwk.alg` and allowed, signature valid
     with `cnf.jwk`, `Content-Digest` recomputed over the received body.
   - wpt: one `Authorization`, scheme `WPT`; `typ` `wpt+jwt`; `alg` =
     `cnf.jwk.alg`; signature with `cnf.jwk`; `aud` one of
     `wimse.audiences`; `exp` not passed and no further than 5 min ahead;
     `wth` matches; `tth`/`oth` match their headers and any `oth` entry
     not understood refuses it.
4. **Replay**: the nonce (signature) or `jti` (WPT) goes into the
   existing replay cache, keyed by the Workload Identifier, for the
   proof's lifetime; a repeat is refused.
5. **Answer a failure** with 400 + `wimse-signature-invalid` problem
   details (http-signature) or 401 + `WWW-Authenticate: WPT` (wpt). The
   log says which check failed (`wimse.refused`, with the reason); the
   response does not.
6. **The caller** is the Workload Identifier, matched against
   `a2a.principals[].match.workload`. The identifier and its trust domain
   are on the principal (`caller.workload`, `caller.trust_domain`) for
   policies, CEL and the audit stream.
7. **Signed responses**: when the request had `wimse-sign-response: true`
   (or policy requires it), agentd signs the response with its own WIT
   per §2. A streamed response (SSE) cannot carry `Content-Digest`, so it
   is answered `400 wimse-signed-response-unavailable`; with no
   `wimse.identity`, `501 wimse-signed-response-unsupported`. A
   successful response is never sent unsigned when one was required.

**mTLS** (mutual-tls -03): when a client certificate arrives and its
issuer is a configured trust domain's `ca_file`, the stricter rules
apply: exactly one URI SAN, a valid Workload Identifier, its chain to an
anchor of the identifier's own trust domain. Such a caller is matched by
`workload` too. Existing `san`/`spki` matching is unchanged for
certificates outside WIMSE trust domains.

**The card** says what the listener accepts: an `HTTPAuthSecurityScheme`
with `scheme: WPT` when `wpt` is accepted, and an A2A extension
`https://agentd.dev/a2a/ext/wimse` declaring the http-signature profile
and the accepted trust domains (not required), since A2A has no scheme
for RFC 9421.

## 6. Workflows

No new node: WIMSE is how a step's call is authenticated, not a step.
- `mcp`, `a2a` and `http` steps call endpoints with `kind: wimse` and so
  present agentd's identity on every hop of a run.
- A run started by a WIMSE-authenticated caller (an A2A message, a
  webhook) carries `caller.workload` and `caller.trust_domain`, so a
  workflow's `when:`/CEL guard and a `policies` rule can branch on which
  workload asked.
- The `_runtime` stream emits `wimse.identity.reloaded`,
  `wimse.identity.expired` and `wimse.refused`, so a workflow can watch
  for an identity about to lapse.

## 7. Out of scope (and why)

- **Issuing WITs** (an Identity Server, local issuance): the platform's
  role in the architecture; no WG draft yet for local issuance.
- **Token exchange at trust boundaries** (RFC 8693) and **transaction
  tokens**: agentd forwards a `Txn-Token` it was given (covered by the
  signature, bound by `tth`) but does not mint one.
- **The individual AI-agent drafts** (delegation chains, mandates,
  evidence binding…): 28 individual submissions, none adopted.
- **Message binding** beyond HTTP (draft-nandakumar-wimse-wpt-message-
  binding): individual, not adopted.

## 7a. The SPIFFE Workload API (D5)

The official proto (`spiffe/spiffe` `standards/workloadapi.proto`,
Apache-2.0; the WIT profile is "Incubating", SPIRE 1.16.0 behind
`enable_wit_svids`) defines, on `service SpiffeWorkloadAPI` (no package):

- `FetchWITSVID(WITSVIDRequest{spiffe_id}) returns (stream
  WITSVIDResponse{repeated WITSVID svids})`, each `WITSVID{spiffe_id,
  wit_svid (compact JWS), wit_svid_key (JWK private key), hint}`;
- `FetchWITBundles(WITBundlesRequest{}) returns (stream
  WITBundlesResponse{map<string,string> bundles})`, JWK sets keyed by
  trust-domain SPIFFE ID.

agentd speaks it with the `tonic`/`prost` already in its graph (through
the official `a2a-pb`): the messages are written out by hand from the
proto (seven fields; no build step, no `protoc`), the client is
`tonic::client::Grpc` with the prost codec over the unix socket, and
every call carries the metadata `workload.spiffe.io: true`. The socket is
`identity.workload_api.socket` or `SPIFFE_ENDPOINT_SOCKET`
(`unix:///abs/path` or `tcp://ip:port`). Both streams are held open and
each message replaces the identity or the bundles; a broken stream is
re-opened with backoff, keeping the last good values until their `exp`.
`Unimplemented` (no WIT profile) is reported once, plainly. With several
SVIDs, `spiffe_id` then `hint` picks one; ambiguity is refused at start
(as built: with no selector the first, the default SVID, is taken; §11).
The unofficial `spiffe` crate (an individual's; no WIT support) is not
used.

**Algorithms.** WIT-SVIDs are signed and keyed with RS, ES and PS
families (and ML-DSA); the WIMSE drafts' examples use Ed25519 and ES256.
agentd supports, for both the issuer's signature and the `cnf` key,
`ES256`, `ES384`, `RS256`, `PS256` and `Ed25519`/`EdDSA` (all on `ring`);
ML-DSA is refused with a reason (no implementation in `ring`).

## 8. Testing

- Unit: identifier parsing and comparison (every MUST of identifier §4.1
  and §7.1), WIT validation (each rule, alone), signature bases against
  hand-computed ones, WPT claims and hashes.
- **Test vectors**: draft-miao-wimse-http-signature-test-vectors-00
  (individual, cites -08) has deterministic keys, WITs and six positive
  vectors (P-01…P-06) with signature bases. Its WITs inside the printed
  bases are a placeholder, so the bases are rebuilt with the full WIT and
  checked; the vectors whose bases match are pinned as tests, the others
  recorded as a defect of that draft (not reported upstream: no external
  issues).
- e2e: agentd → agentd over A2A with each proof and with signed
  responses; refused cases (wrong trust domain, expired, replayed, wrong
  audience, a tampered covered header, two tagged signatures); mTLS with
  a WIC; an MCP server reached with `kind: wimse`; key rotation by atomic
  rename while calls run.
- Conformance: a `wimse` family in `agentd-conformance`.

## 9. Decisions for the user

- **D1 — which proofs.** (a) both HTTP Message Signatures and WPT
  *(recommended: the signature profile is at the IESG and is the default;
  WPT is small on top of the same WIT and is what non-RFC 9421 peers
  use)*; (b) HTTP Message Signatures only.
- **D2 — where.** (a) outbound on every endpoint kind (MCP, A2A peers,
  HTTP endpoints, intelligence) and inbound on the A2A listener, AG-UI
  door and webhooks *(recommended)*; (b) A2A and MCP only.
- **D3 — signed responses.** (a) both directions: sign agentd's answers
  when asked, verify a peer's when agentd asks *(recommended: the draft
  makes the request flag binding, and a server that ignores it fails
  interop)*; (b) never sign, answer 501.
- **D4 — mTLS.** (a) apply mutual-tls -03 to certificates from a WIMSE
  trust domain's `ca_file`, matched by `workload` *(recommended)*;
  (b) leave mTLS as it is.
- **D5 — where the WIT comes from.** (a) files only, re-read on rotation;
  (b) also the SPIFFE Workload API over its socket. **Chosen: (b)**, §7a.

## 10. Phases

- **P1 (core)** — `wimse/`: identifier, keys and algorithms, WIT
  verification, the RFC 9421 profile (request and response, sign and
  verify), WPT (mint and verify), the identity source (files and the
  Workload API, §7a), the `wimse:` config section and `auth.kind: wimse`;
  unit tests and the test vectors.
- **P2 (outbound) ∥ P3 (inbound)**, on P1:
  - P2 — every endpoint kind signs (or sends a WPT); signed responses
    verified; e2e against a verifying peer.
  - P3 — the listener, the AG-UI door and webhooks verify both proofs;
    replay; `workload` principals and `caller.workload`; signed
    responses; mTLS (D4); the card; the conformance family.
- **P4** — docs (`docs/wimse.md`, configuration, security), agentd ↔
  agentd e2e over both proofs, a mock Workload API in tests, review.

## 11. As built: where it differs from this text

- **The `workload` matcher combines.** §3 shows `workload` alone. As built,
  a rule's `workload` combines with `san`, `sub`, `spki` and `bearer_ref`:
  the same request must then also bring a certificate or a bearer they
  match. A rule's bearer presented without the workload's proof admits
  nobody. `workload` is refused beside `token_iss` or `uid`, since those
  callers are decided apart and the rule could never match. `any` stays
  alone in its rule.
- **A verified workload is decided by `workload` rules alone.** One that no
  rule names has no role. It is never the implicit operator, even on a
  loopback listener with no rules: a WIT proves who a workload is, not that
  it may call. It is decided after the unix peer and before any bearer.
- **A2A peers take `proof: wpt` only, with no `sign_response`.** §4 and D2
  assumed every outbound kind could sign. The official A2A client
  (`a2a-client-lf`) lets agentd add headers to a request, but does not show
  it the URL and body it sends or the answer it gets. So an A2A peer gets a
  WPT made per request, and the load refuses `http-signature` and
  `sign_response` there, saying why. Nothing upstream was filed.
- **`max_skew` also applies at expiry.** A WIT's `exp`, a signature's
  `expires` and a WPT's `exp` are each accepted up to `max_skew` past. The
  test vector N-09b (draft-miao-…-test-vectors-00), expired by one second,
  is refused only with a skew of zero.
- **A request not answered whole is refused before it runs.** §5.7
  answers a stream `400 wimse-signed-response-unavailable`. As built, this
  happens before the request does anything, and it goes by an allow-list:
  only the unary A2A methods and the operator extension's methods are
  answered whole. A stream (`SendStreamingMessage`, `SubscribeToTask`,
  `agentd.events/SubscribeToEvents`), a JSON-RPC batch, an unknown method
  and a run at the AG-UI door are refused.
- **A workload certificate is judged only as one.** A client certificate
  that a trust domain's CA issued is never matched by ordinary `san`, `sub`
  or `spki` rules. If it fails the WIMSE rules, or no longer verifies, the
  request gets `401`. The URI SAN's trust domain picks the one CA the chain
  is checked against. `ca_file` is read once at start and used by both the
  TLS handshake and that check, so it is restart-only, like the rest of
  `wimse:`.
- **The replay cache is bounded per workload.** A proof is kept until it
  expires, and never longer than its largest allowed lifetime plus
  `max_skew`. Each workload holds at most 4096. Once the whole cache is
  full, a workload over its fair share is refused, and no one else is. On
  the A2A listener a proof is claimed only after a `workload` rule names
  the workload. Header fields are bounded (8 KB, 64 members) before they
  are parsed.
- **A WIT-SVID is picked by default.** With several WIT-SVIDs and no
  `spiffe_id` or `hint`, the first one is taken. That is the Workload API's
  default SVID.
- **A signature-only listener requires the extension.** When an HTTP
  Message Signature is the only way in, the card marks the wimse extension
  `required`, since no A2A security scheme can say so.
- **Answer signatures are checked at any status.** A signed error answer
  is verified as a success would be. Pinning which peer workload must sign
  an answer (an `auth.peer_workload` pattern) is not built: the answer is
  checked against the trust domains the peer's section names.
- **Webhooks check Workload Identity Certificates too.** The webhook
  listener's TLS takes the trust domains' `ca_file` as the A2A listener's
  does, and a raw handler now gets the client's chain to check.
- **`caller.workload` is on the start's output, not the run's `caller`.** A
  routed A2A message's `match` start and a webhook's start carry
  `caller.workload` and `caller.trust_domain` in their output, where a
  `when:` guard reads them as `steps.<start>.output.caller.workload`.
  Policies match the principal a `workload` rule names
  (`match.principal`), and the audit line carries both fields.
- **A trust domain is client authentication.** A listener bound beyond
  loopback needs some client authentication. `wimse.trust_domains`
  satisfies that, as `a2a.inbound_tokens` does, because a caller with no
  proof gets no role.
- **Its own JOSE.** `wimse/` has its own JWS and RFC 9421 code on `ring`,
  rather than `aauth/sig.rs` (an Ed25519 signer behind `aauth`) or the
  A2A inbound JWS helpers (behind `a2a` + `oauth`), so that `wimse` stands
  on its own feature.
- **More events.** Beyond §6's three: `wimse.identity.refused`,
  `wimse.identity.unimplemented`, `wimse.bundles.updated` and
  `wimse.response.unsigned`.
