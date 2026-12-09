# The wimse extension

| | |
|---|---|
| URI | `https://agentd.dev/a2a/ext/wimse` |
| Schema | [`https://agentd.dev/a2a/ext/wimse/schema.json`](https://agentd.dev/a2a/ext/wimse/schema.json) (JSON Schema draft 2020-12) |
| Kind | A2A profile extension: a declaration on the card, no method, no change to a core structure |
| Required | only when an HTTP Message Signature is the listener's only way in |
| Applies to | no method: the proofs are verified by the transport before any method is read |

This page is the normative specification of the URI above. It is served at
that URI.

**The URI carries no version.** An incompatible change takes a new URI with a
new name, never a `/vN` suffix: A2A 1.0.1 §4.6.3 and §5.8 say a URI's meaning
MUST NOT change under a peer that already speaks it.

A WIMSE workload (a service with a Workload Identity Token, a WIT) can
authenticate to an agentd listener without a bearer or an account. A2A's
security schemes can name one of the WIMSE proofs, the Workload Proof Token
(`HTTPAuthSecurityScheme` with `scheme: WPT`). They cannot name the other, the
HTTP Message Signatures profile. They also cannot say which trust domains the
agent accepts. This extension says both.

## Params

| key | type | card | meaning |
|---|---|---|---|
| `schema` | string | public | the URL of this extension's schema bundle |
| `proofs` | array of string (`http-signature`, `wpt`) | public | the proofs of possession the listener verifies |
| `trustDomains` | array of string | public | the trust domains whose WITs (and Workload Identity Certificates) are accepted |
| `signedResponses` | boolean | public | whether a caller that asks for a signed answer gets one |

The card declares the extension while the instance has a trust domain to
verify callers against (`wimse.trust_domains`).

The declaration is marked `required` when the listener accepts
`http-signature`, no `wpt`, and no other scheme the card can name. Then a
client that cannot sign has no way in, and the card says so instead of
declaring no requirement at all.

## Proofs

A request carries exactly one proof, next to its WIT in the
`Workload-Identity-Token` header:

- **`http-signature`** (draft-ietf-wimse-http-signature): an RFC 9421 signature
  tagged `wimse-workload-to-workload`. It covers `@method`, `@path`, `@query`,
  `workload-identity-token`, and `content-type` and `content-digest` when the
  request has a body; its `wimse-aud` parameter names this agent, and its
  `wimse-sign-response` parameter asks for a signed answer.
- **`wpt`** (draft-ietf-wimse-wpt): `Authorization: WPT <token>`, bound to the
  WIT by `wth` and to any transaction or other token by `tth` / `oth`.

A **Workload Identity Certificate** (draft-ietf-wimse-mutual-tls) works too: a
client certificate that chains to a trust domain's `ca_file` and has exactly
one URI SAN, a Workload Identifier in that trust domain.

A request with no proof falls through to the listener's other caller rules.
A request with two proofs (two WIMSE-tagged signatures, or a signature and a
WPT) is refused.

## Refusals

A refusal never says which check failed:

- a bad `http-signature` gets `400` with the RFC 9457 problem
  `https://iana.org/assignments/http-problem-types#wimse-signature-invalid`;
- a bad `wpt` gets `401` with `WWW-Authenticate: WPT`.

A workload that proves who it is still needs a role. The `a2a.principals` rule
whose `match.workload` pattern admits its identifier names it. With no such
rule the caller has no role.

## Signed responses

A caller whose signature sets `wimse-sign-response` gets an answer signed
with the agent's own WIT and key. The signature covers `@status`,
`content-digest`, `workload-identity-token`, and the request's method and
target (`;req`). Its `wimse-req-nonce` parameter echoes the request's nonce.
The caller is never sent an unsigned success:

- a request that is not answered whole is refused `400`
  `…#wimse-signed-response-unavailable` before it runs. Only the unary A2A
  methods and the operator extension's methods are answered whole; a
  stream (`SendStreamingMessage`, `SubscribeToTask`,
  `agentd.events/SubscribeToEvents`), a JSON-RPC batch, an unknown method
  and a run at the AG-UI door are not;
- an agent with no identity of its own (`signedResponses: false`) refuses
  `501` `…#wimse-signed-response-unsupported`.
