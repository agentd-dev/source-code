# Workload identity with WIMSE

This guide gives agentd a workload identity of its own, issued by your
platform, and lets it check the identity of the workloads that call it. It is
for operators who run agentd beside services that already have SPIFFE or
WIMSE identities: a SPIRE deployment, a mesh, or an identity server. After it
you can have agentd prove which workload it is to MCP servers, HTTP endpoints,
model providers and other agents, and admit callers by their workload
identifier instead of by a shared bearer.

> **Preview.** agentd implements the IETF WIMSE drafts listed under
> [Drafts and revisions](#drafts-and-revisions). They are Internet-Drafts,
> work in progress, and may still change. The release binaries and the image
> carry the `wimse` build feature, and it does nothing until you write a
> `wimse:` section.

## What it is

WIMSE (Workload Identity in Multi System Environments) is the IETF's way for
one running workload to prove to another which workload it is, over HTTP and
across trust boundaries. It has four parts:

| Term | Meaning |
|---|---|
| Workload identifier | A URI that names one workload, `spiffe://prod.example.com/agents/triage`. Its authority is the *trust domain*. |
| Workload Identity Token (WIT) | A signed JWT (`typ: wit+jwt`) the platform issues to a workload. Its `sub` is the identifier and its `cnf.jwk` is a public key. A WIT alone proves nothing: it is never a bearer token. |
| Proof of possession | What a caller adds to each request to show it holds the WIT's key: an HTTP Message Signature (RFC 9421, the default) or a Workload Proof Token (`Authorization: WPT`). |
| Workload Identity Certificate (WIC) | The X.509 form of the same identity, used with mutual TLS: a client certificate with exactly one URI SAN, the identifier. |

Each trust domain has its own trust anchors: the keys its WITs are signed
with and the CA its certificates chain to. You configure them yourself. A
token from one domain is checked only against that domain's anchors, and
agentd never fetches a key because a token names an issuer.

agentd plays two roles:

- **Caller.** It sends its own WIT with a proof on each request to an
  endpoint whose `auth.kind` is `wimse`.
- **Callee.** It verifies a caller's WIT and proof on the A2A listener (and so
  the AG-UI door and the operator surface) and on webhooks. It then admits
  the caller by its identifier through `a2a.principals`.

agentd does not issue WITs. That is the platform's job: SPIRE's WIT-SVIDs, a
mesh, or an identity server.

## When to use it

Use it when the services agentd talks to, or the services that call agentd,
already have workload identities. A WIT is short-lived and bound to a key the
workload holds, so a stolen one cannot be replayed on its own. Nobody has to
hand out, store or rotate a shared secret for agentd.

Use something else when:

- the other side is a person: see [Signing in](a2a.md#signing-in);
- the other side wants an OAuth token: see [Outbound credentials](authentication.md);
- you only need mutual TLS with SPIFFE X.509-SVIDs and nothing above the TLS
  layer: see [SPIFFE workload identity](authentication.md#spiffe-workload-identity).

## Configure the identity

One `wimse:` section holds agentd's own identity and the trust domains it
accepts. It is operator-only (an instruction document cannot write it) and
takes effect at restart.

### From files

A platform agent or a sidecar writes the WIT and its private key to files:

```yaml
# needs: ./wimse/wit.jwt, ./wimse/wit.key, ./wimse/prod.jwks.json
wimse:
  identity:
    wit_file: ./wimse/wit.jwt     # the WIT, a compact JWS
    key_file: ./wimse/wit.key     # its private key: a JWK, or PKCS #8 PEM
  trust_domains:
    - name: prod.example.com
      keys: ./wimse/prod.jwks.json  # the domain's WIT issuer keys, a JWK set
  audiences: [https://agent.prod.example.com]
```

Both files are read again when they change. Write them by atomic rename, as
SPIRE's helper does. A read that fails is retried, and the last good pair is
kept meanwhile. A key whose public half is not the WIT's `cnf.jwk` is refused.

### From the SPIFFE Workload API

agentd can also take its identity straight from a SPIRE agent's Workload API
socket:

```yaml
wimse:
  identity:
    workload_api:
      socket: unix:///run/spire/agent.sock   # unset: SPIFFE_ENDPOINT_SOCKET
      spiffe_id: spiffe://prod.example.com/agents/triage  # when several are offered
  trust_domains:
    - name: prod.example.com
      keys: workload_api        # the domain's keys from FetchWITBundles
  audiences: [https://agent.prod.example.com]
```

agentd holds two streams open, `FetchWITSVID` and `FetchWITBundles`. Each
message replaces the identity or the trust bundles. A broken stream is opened
again with backoff, and the last good values are kept until they expire.
With several WIT-SVIDs, agentd takes the first, which is the Workload API's
default SVID, and `wimse.identity.reloaded` names it. To pick another, set
`spiffe_id`, `hint` or both. A selector that matches more than one SVID, or
none, is refused. `socket` is `unix:///abs/path` or `tcp://ip:port`.

The WIT profile of the Workload API is *incubating* in the SPIFFE
specification. SPIRE serves it from 1.16 behind the experimental
`enable_wit_svids` flag. A SPIRE that does not serve it answers
`Unimplemented`. agentd reports that once, as `wimse.identity.unimplemented`,
and runs without an identity.

### The fields

| Path | Default | What it does |
|---|---|---|
| `wimse.identity.wit_file`, `.key_file` | — | agentd's WIT and its private key (both, or `workload_api`). |
| `wimse.identity.workload_api` | — | `{socket, spiffe_id, hint}`: the identity from the Workload API. |
| `wimse.trust_domains[]` | `[]` | `{name, keys, ca_file}`: each trust domain whose workloads may call. `keys` is a JWK set file, or `workload_api`. `ca_file` is the domain's CA, for its certificates over mutual TLS. |
| `wimse.audiences` | `[]` | What a caller's `wimse-aud` or WPT `aud` may name to reach agentd, compared exactly. Never derived from `Host`. With none, every proof is refused. |
| `wimse.proofs` | both | The proofs accepted inbound: `http-signature`, `wpt`. |
| `wimse.max_skew` | `60s` | The clock skew allowed on a WIT's and a proof's times, at most `5m`. |

### Algorithms

For both the issuer's signature on a WIT and the `cnf` key, agentd accepts
`ES256`, `ES384`, `RS256` (2048 bits or more), `PS256`, `Ed25519`
(`EdDSA`), and the post-quantum `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`
(RFC 9964: an `AKP` key whose `alg` names the level, its public key in
`pub`). agentd's own key may be ML-DSA too, as a private `AKP` JWK whose
`priv` is the 32-byte seed, or as PKCS #8. A WIT or key with any other `alg`
is refused.

## Call as a workload

An endpoint whose `auth.kind` is `wimse` gets agentd's identity on each
request. It works on an MCP server, an MCP registry, an `http.endpoints`
entry, a model connection or provider, and an A2A peer:

```yaml
# needs: ./wimse/wit.jwt, ./wimse/wit.key
wimse:
  identity: {wit_file: ./wimse/wit.jwt, key_file: ./wimse/wit.key}
mcp:
  servers:
    - name: inventory
      endpoint: https://inventory.prod.example.com/mcp
      auth:
        kind: wimse
        proof: http-signature   # the default; or wpt
        sign_response: true     # require a signed answer
http:
  endpoints:
    ledger:
      endpoint: https://ledger.prod.example.com
      auth: {kind: wimse, audience: https://ledger.prod.example.com}
```

| Field | Default | What it does |
|---|---|---|
| `proof` | `http-signature` | `http-signature` signs the request (RFC 9421). `wpt` sends `Authorization: WPT`. |
| `audience` | the request's URL | What `wimse-aud` or the WPT's `aud` names. Set it to the value the callee lists among its audiences. |
| `sign_response` | `false` | Ask for a signed answer, and fail the call without one. `http-signature` only. |
| `wit_file`, `key_file` | `wimse.identity` | An identity for this endpoint alone (both, or neither). |

On each request:

- With **`http-signature`**, agentd adds `Workload-Identity-Token` and, for a
  body, `Content-Digest`. It signs the method, path and query and every
  profile header the request carries, including an `Authorization` that
  another layer set. The signature is created now, expires in a minute and
  carries a fresh 128-bit nonce. It has no `keyid` and no `alg`: the WIT's
  `cnf.jwk` names both.
- With **`wpt`**, agentd adds `Workload-Identity-Token` and
  `Authorization: WPT <token>`. The token lives a minute, has a fresh `jti`,
  and is bound to the WIT (`wth`) and to a `Txn-Token` the request carries
  (`tth`). Because the WPT is the request's `Authorization`, the load refuses
  `proof: wpt` beside a token or an `Authorization` header on the same
  endpoint.
- An expired WIT is never used. The request is not sent, the call fails and
  says why, and `wimse.identity.expired` is logged.

**The answer.** With `sign_response`, an answer with no signature, or a bad
one, fails the call. Without it, an unsigned answer is accepted and a signed
one is still checked. A signature on an error answer is checked too; only a
success must be signed. `sign_response` is for calls answered whole. A streamed
answer (an MCP server's SSE stream) has no `Content-Digest` to sign, so a peer
refuses it (`wimse-signed-response-unavailable`), and agentd reports that
plainly.

**A2A peers take `proof: wpt` only, and no `sign_response`.** agentd's A2A
client is the A2A project's official SDK. It lets agentd add headers to a
request, but it does not show agentd the URL and body it is about to send,
or the answer it got. agentd cannot sign what it cannot see, so the load
refuses `http-signature` and `sign_response` on a peer and names the reason.
A WPT covers no body, so it fits:

```yaml
# needs: ./wimse/wit.jwt, ./wimse/wit.key
wimse:
  identity: {wit_file: ./wimse/wit.jwt, key_file: ./wimse/wit.key}
a2a:
  peers:
    - name: billing
      endpoint: https://billing.prod.example.com
      auth: {kind: wimse, proof: wpt, audience: https://billing.prod.example.com}
```

The WIT and its key never reach a model, a log line, a trace attribute or a
tool result. WPTs and signatures are not logged either.

## Accept workload callers

With trust domains configured, the A2A listener and the webhook listener
verify a WIMSE proof before they read anything else from the request:

```yaml
# needs: ./wimse/prod.jwks.json, ./wimse/prod-ca.pem, ./tls/cert.pem, ./tls/key.pem
a2a:
  listen: https://0.0.0.0:8443
  url: https://agent.prod.example.com
  tls: {cert: ./tls/cert.pem, key: ./tls/key.pem}
  principals:
    - id: billing
      match: {workload: "spiffe://prod.example.com/billing/*"}
      role: agent
      grants: [message.send, tasks.get]
wimse:
  trust_domains:
    - name: prod.example.com
      keys: ./wimse/prod.jwks.json
      ca_file: ./wimse/prod-ca.pem
  audiences: [https://agent.prod.example.com]
  proofs: [http-signature, wpt]
```

### Which proof

A request carries one of:

- an HTTP Message Signature tagged `wimse-workload-to-workload`;
- `Authorization: WPT`;
- a Workload Identity Certificate over mutual TLS (below).

If it carries none, the listener's other caller rules apply unchanged:
bearers, certificates, tokens. A trust domain counts as client
authentication, like an inbound-token issuer, so a listener bound beyond
loopback may take WIMSE callers alone. A request with two signatures tagged for
WIMSE, or with a signature and a WPT, is refused. A proof whose kind is not
in `wimse.proofs` is refused.

### What is checked

- **The WIT.** It must be one compact JWS with `typ: wit+jwt` and an allowed
  asymmetric `alg`. Its `sub` must be a valid identifier whose trust domain
  is configured, and its signature must verify under that domain's keys
  only. `kid` only picks among those keys. `jku`, `jwk`, `x5u` and `x5c` are
  never read, and `crit` is refused. `exp` must not have passed, give or take
  `max_skew`, and `cnf.jwk` must carry an `alg`.
- **A signature.** It must have the required parameters and no `keyid` or
  `alg`. It must cover the required components. Its window must hold
  (`created` up to now, `expires` not passed, give or take `max_skew`, and at
  most five minutes long). Its `wimse-aud` must be exactly one of
  `wimse.audiences`. It must verify with `cnf.jwk`, and a body's
  `Content-Digest` is computed again over the bytes received.
- **A WPT.** It must have `typ: wpt+jwt` and the WIT's `alg`, and verify with
  `cnf.jwk`. Its `aud` must be one of `wimse.audiences`. Its `exp` must not
  have passed and may be at most five minutes ahead. `wth` must match the
  WIT, and `tth` and `oth` the headers they bind. An `oth` entry agentd does
  not know refuses the request.
- **Replay.** A signature's nonce, or a WPT's `jti`, is remembered for each
  workload until the proof expires, and never longer than its largest
  allowed lifetime plus `max_skew`. Seen again, the request is refused. On
  the A2A listener a proof is remembered only once a `workload` rule names
  the workload, so a workload with no role takes no room. Each workload may
  hold at most 4096 proofs at a time. When the whole cache (65,536) is full,
  a workload over its fair share is refused, so one busy or hostile workload
  locks out only itself.
- **Size.** `Signature-Input`, `Signature` and `Content-Digest` are each
  refused past 8 KB, or past 64 members or parameters, before they are
  parsed.

### Refusals

A refusal never says which check failed:

- a bad signature gets `400` with the RFC 9457 problem
  `https://iana.org/assignments/http-problem-types#wimse-signature-invalid`;
- a bad WPT gets `401` with `WWW-Authenticate: WPT`;
- a bad certificate gets `401`.

The reason is logged as `wimse.refused`, with the proof and the identifier
the request claimed. Nothing secret is in that line.

### Signed answers

A caller whose signature sets `wimse-sign-response` gets an answer signed
with agentd's own WIT and key. The signature covers `@status`,
`content-type`, `content-digest`, `workload-identity-token` and the request's
method, path and query (`;req`). `wimse-req-nonce` echoes the request's
nonce. A caller that asked is never sent an unsigned success:

- A request that is not answered whole is refused before it runs, with
  `400 …#wimse-signed-response-unavailable`. Only the unary A2A methods and
  the operator extension's methods are answered whole. So
  `SendStreamingMessage`, `SubscribeToTask`,
  `agentd.events/SubscribeToEvents`, a JSON-RPC batch, an unknown method
  and a run at the AG-UI door are all refused.
- An agentd with no `wimse.identity` refuses with
  `501 …#wimse-signed-response-unsupported`.

### Mutual TLS

A trust domain's `ca_file` is added to the listener's TLS. A client
certificate is then not required of every caller, but one that chains to
that CA is held to the WIMSE mutual-TLS rules. It must have exactly one URI
SAN and a valid identifier. The identifier's trust domain picks the CA it is
checked against, and the chain must verify to that CA. Such a caller is a
workload, matched by `workload` rules like a WIT.

A certificate issued by a trust domain's CA is only ever judged as a
workload certificate. If it breaks a rule, or no longer verifies (it has
expired, say), the request gets `401`. It is never matched by `san`, `sub`
or `spki` rules instead. Only a certificate from `a2a.tls.client_ca` is
matched by those rules.

`ca_file` is read once, at start, and used for both the handshake and that
check. Changing it needs a restart, like the rest of `wimse:`. This holds on
the A2A listener and on the webhook listener alike. On the webhook listener
the request's bearer and certificate are passed to the `workload` rules too.

## Who a workload is

A verified workload is named by the `a2a.principals` rules with a
`match.workload`, and by no others:

- `workload` is an identifier, or a pattern with one `*` in the path
  (`spiffe://prod.example.com/billing/*`). The scheme and trust domain are
  always matched whole and literally, the path by the glob. Both sides are
  normalised first (RFC 3986 syntax normalisation), and `%2F` stays encoded.
- The first rule whose pattern admits the identifier names the caller: the
  rule's `id` under its role, or, with no `id`, `<role>:<identifier>`.
- `workload` combines with `san`, `sub`, `spki` and `bearer_ref`. A rule
  that names one of these as well admits the workload only when the same
  request also brings a certificate or bearer they match. A rule's bearer
  presented without the workload's proof admits nobody.
- `workload` does not combine with `token_iss` or `uid`: those callers are
  decided apart, so such a rule could never match. Write two rules instead.
  `any` stays the only matcher of its rule.
- A verified workload that no rule names has no role and is refused. A WIT
  proves who a workload is, not that it may call. **A verified workload
  never becomes the implicit operator**, even on a loopback listener with no
  rules.

### In workflows, policies and the audit

A verified caller's identifier and trust domain travel with its work:

- A plain A2A message routed to a workflow's `match` start carries
  `caller.workload` and `caller.trust_domain` in the start's output, beside
  `caller.principal`.
- A webhook delivery carries `caller: {workload, trust_domain, proof,
  principal}` in its start's output. `principal` is the principal a
  `workload` rule names, or `null`. With a rule, the run acts as that
  principal.
- `security.policies[].match.principal` matches the principal a workload
  rule named, like any other principal.
- The audit line of a workload's request carries `workload` and
  `trust_domain`.

## Workflows

WIMSE adds no node. It decides who a step's call says it is and which caller
a run may trust. A run started by a workload can branch on which workload
asked, and its steps call with agentd's own identity:

```yaml
# needs: ./wimse/wit.jwt, ./wimse/wit.key, ./wimse/prod.jwks.json
wimse:
  identity: {wit_file: ./wimse/wit.jwt, key_file: ./wimse/wit.key}
  trust_domains:
    - {name: prod.example.com, keys: ./wimse/prod.jwks.json}
  audiences: [https://hooks.prod.example.com]
webhooks:
  listen: http://127.0.0.1:8090
http:
  endpoints:
    ledger:
      endpoint: https://ledger.prod.example.com
      auth: {kind: wimse}
mcp:
  servers:
    - name: inventory
      endpoint: https://inventory.prod.example.com/mcp
      connect: on_use
      auth: {kind: wimse, sign_response: true}
workflows:
  - name: restock
    steps:
      hook: {kind: webhook, path: /hooks/restock, methods: [POST], respond: sync}
      # Only the warehouse workload may restock. A delivery with no WIMSE
      # proof has no caller: the fallback gives it an empty one.
      who:
        kind: assign
        depends_on: [hook]
        writes: workload
        value: "{{ steps.hook.output.caller.workload | \"\" }}"
      check:
        kind: mcp.tool
        depends_on: [who]
        when: "vars.workload == 'spiffe://prod.example.com/warehouse/stock'"
        server: inventory
        tool: reserve
        args: {sku: "{{ steps.hook.output.body.sku }}"}
      post:
        kind: http
        depends_on: [check]
        endpoint: ledger
        method: POST
        url: /entries
        json: {sku: "{{ steps.hook.output.body.sku }}"}
      done: {kind: finish, depends_on: [post]}
```

`check` and everything that depends only on it are pruned for any other
caller. The MCP call is signed and its answer must be signed. The ledger
call is signed with the default audience, the request's URL.

To act on an identity before it lapses, watch the `_runtime` stream for
`wimse.identity.expired` (see [Events and status](#events-and-status)).

## Admit only named workloads on a route

A webhook route can require a workload instead of a shared secret. With
`auth: {workload: <pattern>}`, a delivery is accepted only when its WIMSE
proof verifies and the pattern admits its identifier. A delivery with no
proof, or another workload's, is refused `401` before any run starts:

```yaml
# needs: ./wimse/prod.jwks.json, ./tls/hooks.pem, ./tls/hooks.key
wimse:
  trust_domains:
    - {name: prod.example.com, keys: ./wimse/prod.jwks.json}
  audiences: [https://hooks.prod.example.com]
webhooks:
  listen: https://0.0.0.0:8090
  tls: {cert: ./tls/hooks.pem, key: ./tls/hooks.key}
workflows:
  - name: restock
    steps:
      hook:
        kind: webhook
        path: /hooks/restock
        methods: [POST]
        auth: {workload: "spiffe://prod.example.com/warehouse/*"}
      done: {kind: finish, depends_on: [hook]}
```

The pattern is written as a `workload` rule's is: one `*`, in the path. Its
trust domain must be under `wimse.trust_domains`, or no delivery could prove
it, and the load refuses it. `workload` is the route's whole verifier, so it
does not combine with `hmac`, `bearer`, `header` or `jwt`.
`webhooks.default_auth.workload` gives every route without its own `auth`
the same rule. Under [`security.zero_trust`](zero-trust.md) a route must
have a verifier, and this is the one that names a workload.

## The card

While `wimse.trust_domains` names a domain, the listener's agent card says
how to reach it as a workload:

- an `HTTPAuthSecurityScheme` with `scheme: WPT`, when `wpt` is accepted;
- the extension
  [`https://agentd.dev/a2a/ext/wimse`](ext/wimse.md). It is required only
  when an HTTP Message Signature is the listener's only way in, since no
  A2A security scheme can say so. It
  declares the proofs accepted, the trust domains, and whether signed answers
  are available. A2A's security schemes cannot name an RFC 9421 signature,
  and this extension fills that gap.

## Events and status

| Event | Level | When |
|---|---|---|
| `wimse.identity.reloaded` | info | A new WIT and key were taken (files changed, or the Workload API sent one): `workload`, `expires`, `generation`. |
| `wimse.identity.expired` | warn | agentd's own WIT expired before a new one came. |
| `wimse.identity.refused` | warn | A new WIT or key was refused (bad file, key not the WIT's `cnf`); the last good pair stays. |
| `wimse.identity.unimplemented` | warn | The Workload API does not serve the WIT profile. |
| `wimse.bundles.updated` | info | The Workload API sent trust bundles: `trust_domains`. |
| `wimse.refused` | warn | A caller's proof or certificate was refused: `proof`, `reason`, `claimed`. |
| `wimse.response.unsigned` | warn | A signed answer was asked for and could not be made. |

These are log lines, so they reach the `_runtime` stream too, where a
workflow can `subscribe` to them. The status document (`agentd --status`,
`admin.status`) has a `wimse` entry. It shows the identity (`workload`,
`expires`, `expired`, `generation`, `error`), the trust domains, the proofs
accepted, and the size of the replay cache.

## Drafts and revisions

| Draft | Revision | What agentd takes |
|---|---|---|
| draft-ietf-wimse-http-signature | -09 | the RFC 9421 profile, requests and answers |
| draft-ietf-wimse-workload-creds | -03 | the WIT and the WIC |
| draft-ietf-wimse-identifier | -04 | the identifier and how it is compared |
| draft-ietf-wimse-wpt | -02 | the Workload Proof Token |
| draft-ietf-wimse-mutual-tls | -03 | the certificate rules over mutual TLS |
| draft-ietf-wimse-arch | -09 | trust domains, anchors per domain |
| SPIFFE Workload API | `workloadapi.proto`, WIT profile | `FetchWITSVID`, `FetchWITBundles` |

The signature code is tested against the test vectors of
draft-miao-wimse-http-signature-test-vectors-00, rebuilt with the full WIT.
That draft prints a placeholder WIT in its signature bases. One negative
vector, N-09b, expects a refusal one second after `expires`. agentd allows
`max_skew` past `expires`, so it refuses N-09b only with a skew of zero.

## Known limits

- **A2A peers take `proof: wpt` only, with no signed answers.** This is a
  limit of the official A2A client, not of WIMSE.
- **`sign_response` is for answers sent whole.** A stream cannot carry the
  `Content-Digest` that a signed answer needs.
- **agentd does not issue WITs or mint transaction tokens.** A `Txn-Token`
  it is given is forwarded and bound (`tth`). Token exchange at a trust
  boundary is not done.
- **No key discovery.** Trust anchors are only what you configure, or what
  the Workload API sends, for each trust domain.
- **The drafts are drafts.** A revision that changes the wire format will
  change agentd with it.

## Next steps

- [Configuration reference: `wimse`](configuration.md#wimse)
- [Who is calling](a2a.md#who-is-calling)
- [Security model: workload identity](security.md#workload-identity)
- [Outbound credentials](authentication.md)
- [RFC 0060](../rfcs/0060-wimse-workload-identity.md)
