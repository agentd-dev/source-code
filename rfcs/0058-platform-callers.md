# RFC 0058: Platform callers — signed invocation assertions, forwarded credentials, routed messages

**Status:** Accepted 2026-12-06 by the user ("do as you recommend, but do
not do it tightly coupled for Rovo and Jira … extensible, protocol based,
compliant with protocols, approaches and standards"). P1 built 2026-12-06 (§3, §4.1–4.3, docs, e2e); P3 built 2026-12-06 (§6); P2 built 2026-12-06 (§5, caller claims, §7).
**Author:** Andrii Tsok (drafted with Claude)
**Date:** 2026-12-06
**Builds on:** RFC 0044 §5.9 (the listener as a resource server:
`a2a.inbound_tokens`), RFC 0043 (principals and sessions), RFC 0054
(workflow nodes for new capabilities)

agentd paths are relative to `crates/agentd/src` unless they start with
`crates/`, `docs/` or `rfcs/`.

---

## 1. Summary

Work platforms now host other people's agents: they show a remote agent
in their own UI and call it over A2A when a person assigns it work. Jira's
remote agents (a Forge `rovo:agentConnector`) are one; the shape is
general. The platform, not a person, is the caller on the wire. It proves
itself with a short-lived JWT it signs per request, and it may hand the
agent credentials for calling the platform back on the person's behalf.

agentd already speaks the A2A 1.0 JSON-RPC binding such a platform calls.
What it lacks is three general capabilities, each defined by existing
standards and none naming a vendor:

1. **Signed invocation assertions** (§3): accept a platform's per-request
   JWT — a JWT assertion in the sense of RFC 7523 §3, verified with
   RFC 7515/7517/7519 under the RFC 8725 best practices — as a caller's
   credential, with a pinned key set, no OAuth metadata, and claims read
   by RFC 6901 JSON Pointer.
2. **Forwarded credentials** (§5): bearer tokens (RFC 6750) a verified
   caller hands over in named request headers, held for that caller's
   work alone and spent only on endpoints the operator pinned.
3. **Routed messages** (§6): a core A2A message — no agentd extension —
   starts a workflow when it matches an `a2a` start node's CEL condition,
   so a platform's structured DataPart can drive deterministic work.

Plus three conformance fixes the platform case exposed (§4): the
`A2A-Version` request parameter (A2A 1.0 §3.6.1), a per-caller cap on a
blocking send's wait, and a listener whose only client authentication is
`a2a.inbound_tokens`.

Everything is configuration over standard mechanisms. A platform is
described by data; there is no Atlassian, Jira or Forge code. §8 is the
worked Jira example, written entirely as configuration.

## 2. Motivation

The user asked whether agentd can be a Jira remote agent. Jira:

- dials an A2A 1.0 JSON-RPC endpoint (`SendMessage`,
  `SendStreamingMessage`, `GetTask`, `SubscribeToTask`, `CancelTask`);
- sends `Authorization: Bearer <FIT>`, a Forge Invocation Token: an RS256
  JWT, `iss: forge/invocation-token` (not a URL), `aud` the app's ARI
  (not a URL), a key set on a CDN origin, no OAuth metadata, a life of
  seconds, the installation in `app.installationId`, the site in
  `context.cloudId`, the person (where there is one) in `principal`;
- sends `x-forge-oauth-user` and `x-forge-oauth-system`, access tokens for
  the platform's REST API (up to 4 h and at least 2 h), and the API base
  in the token's `app.apiBaseUrl`;
- holds a non-streaming request at most 55 s, a stream 15 minutes.

`a2a.inbound_tokens` refuses the FIT on every rule it has: the issuer is
not an `https` URL, publishes no metadata, its keys are off its origin,
its audience is not `a2a.resource`, it names no client and no scope
(`config/settings/inbound.rs:341-434`, `a2a/inbound.rs:794`). Those rules
are right for an RFC 9068 access token. A platform's invocation assertion
is a different, standard thing, and needs its own profile, not a
loosening of the access-token one.

Other platforms have the same three needs with other names: chat
platforms that sign each call with a JWT (Google Chat, Microsoft's Bot
Framework), workflow engines that forward a user's token. Building the
general mechanism once serves them all.

## 3. Signed invocation assertions

`a2a.inbound_tokens[]` gains `profile: assertion`. The existing profiles
(`generic`, RFC 9068; `okta`) are access-token profiles; `assertion` is a
JWT assertion profile, RFC 7523 §3 read for an A2A listener.

```yaml
a2a:
  inbound_tokens:
    - name: platform
      profile: assertion
      issuer: forge/invocation-token            # StringOrURI, RFC 7519 §2
      jwks_uri: https://keys.example.net/.well-known/jwks.json
      audiences: ["ari:cloud:ecosystem::app/8db3…"]
      tenant_claim: /app/installationId          # RFC 6901 JSON Pointer
      subject_claim: /principal
      require_user_token: false                  # no person: the tenant is the caller
      max_token_age: 5m
```

Rules, each refusing rather than warning:

| Rule | Assertion profile | Why |
|---|---|---|
| `issuer` | any StringOrURI, compared byte for byte | RFC 7519 §2, §4.1.1; RFC 7523 §3 item 1 |
| key set | `jwks_uri` **required**, `https` (loopback `http`), pinned; no metadata is read; `jku`, `x5u`, `jwk`, `x5c` never read | there is no metadata to discover; RFC 8725 §3.1, §3.10 |
| `algs` | default `[RS256, ES256]`; `none` and `HS*` refused | RFC 8725 §3.1, §3.2 |
| `typ` | absent or `JWT` by default; `at+jwt` refused; or the configured list | RFC 8725 §3.11 explicit typing: an access token is not an assertion |
| `aud` | **required** `audiences`, each a StringOrURI; `a2a.resource` not used | RFC 7523 §3 item 3 |
| `exp` | required, 60 s skew | RFC 7523 §3 item 4 |
| `nbf`, `iat` | checked when present | RFC 7523 §3 items 5, 6 |
| lifetime | `exp − iat` (or `exp − now` without `iat`) at most `max_token_age` | an assertion is short-lived; RFC 7523 §3 item 4 |
| `crit` | refused | RFC 7515 §4.1.11 |
| client, scopes | not read; `clients`, `scopes_to_skills` and `flow` refused under this profile | an assertion is no OAuth access token |
| subject | `subject_claim`, default `/sub` | RFC 7523 §3 item 2 |
| tenant | `tenant_claim`; a token without it is refused | as today |

**Claims by JSON Pointer.** `subject_claim` and `tenant_claim` take an
RFC 6901 pointer (`/app/installationId`) as well as a top-level name, in
every profile. A pointer must resolve to a non-empty string.

**Who the caller is.** A token whose subject claim names someone is that
person: `user:assertion:<iss>#<tenant>/<subject>`. A token without one
names the platform tenant itself, `agent:assertion:<iss>#<tenant>`, when
`require_user_token: false`; otherwise it is refused. The principal's
source is `assertion`, beside `oidc`, `x509`, `device`.

**Principal rules.** `match.token_iss` names an assertion issuer as it
names an access-token issuer: its role, labels, grants, quotas and
`blocking_wait` (§4.2) apply.

**The card.** An assertion issuer is declared as an `HTTPAuthSecurityScheme`
(`scheme: bearer`, `bearerFormat: JWT`) under its `name`: there is no flow
to declare. It is never on the RFC 9728 metadata, which lists
authorization servers.

**Webhooks.** `webhooks.*.auth.jwt` accepts an assertion issuer: a
platform's lifecycle calls (install, uninstall) start a workflow, checked
against the webhook's own audience with the existing `jti` replay rule.

## 4. Conformance fixes

### 4.1 `A2A-Version` as a request parameter

A2A 1.0 §3.6.1: "Clients MAY provide the `A2A-Version` as a request
parameter instead of a header." The listener reads only the header today
and refuses the query string. It will read `?A2A-Version=` on `POST /`
when the header is absent; with both, they must agree or the request is
`VersionNotSupportedError`. An absent value is still 0.3 (§3.6.2), which
this listener does not serve. A platform whose route cannot set a header
can put the version on its configured URL.

### 4.2 A blocking send's wait, per caller

A platform holds a non-streaming send for a fixed time (Jira: 55 s) and
then fails it; past that it polls `GetTask`. `a2a.blocking_wait` caps
every caller alike. A principal rule gains `blocking_wait`: callers it
names get the task as it stands after that long. A2A 1.0 §3.2.2 permits
this: the server answers with the task when the client's wait cannot be
met, and `returnImmediately` stays the client's own choice.

### 4.3 Inbound tokens are client authentication

A non-loopback listener refuses to load without `a2a.bearer` or
`a2a.tls.client_ca` (`config/settings/mod.rs:11205`), though
`a2a.inbound_tokens` authenticates every caller it names. It will count
as client authentication.

## 5. Forwarded credentials

A verified caller may hand over credentials for calling it back. The
operator names the headers they arrive in, how long they live, and where
they may be sent:

```yaml
a2a:
  inbound_tokens:
    - name: platform
      profile: assertion
      # …
      forward:
        user:                                   # the credential's name
          header: x-forge-oauth-user
          ttl: 4h                                # when the value is opaque
          to: ["https://api.atlassian.com/ex/jira/*"]
      claims:
        api_base: /app/apiBaseUrl                # exposed to the run as caller.api_base
```

- **Captured only from a verified request**, after the assertion or
  access token passed, and kept with that caller's inbound session — in
  memory, never persisted, never logged, never in a model's context, never
  on the observation feed. A later request replaces it. A JWT value
  expires at its own `exp`; an opaque one at `ttl`.
- **Spent only by configuration that names it**: an MCP server or an
  `http` step with `auth: {kind: forwarded, from: platform, credential:
  user}`, sent as `Authorization: Bearer` (RFC 6750) or a named `header`.
- **Only to pinned endpoints**: the request URL must match `to`; anything
  else fails `forward_not_permitted` before a byte is sent. `to` is
  required.
- **Only for that caller's work**: the run must act through an inbound
  session of the issuer `from` names. Autonomous work, another caller's
  work and an expired credential fail `no_delegation` and
  `subject_expired`, as RFC 0044's delegated servers do; an MCP server
  that forwards is a delegated server, so it is hidden from work that
  cannot use it and carries the same taint and gate rules.
- **Selected claims are context, not credentials**: `claims` maps names to
  pointers into the verified token; the run reads them as `caller.<name>`
  in workflow templates and the prompt template. A URL built from a claim
  is still held to `to`.

As built (P2), with the decisions the section left open:

- **The issuer's `name` is required** beside `forward` or `claims`: a
  default name (`enterprise-<n>`) moves when an issuer is inserted before
  it, and `auth.from` must not start naming another issuer.
- **`header`** refuses `authorization`, the hop-by-hop and framing headers
  (RFC 9110 §7.6.1, plus `host` and `content-length`) and a duplicate within
  the issuer. A header sent twice, a value over 16 KiB or one that is no
  visible ASCII is dropped and logged (`a2a.forward.dropped`) with its
  length alone. Every forwarded header is removed from the request before
  the SDK or anything else reads it, whoever sent it.
- **Expiry**: `now + ttl`, or a JWT value's own `exp` when sooner (its
  signature unread). The inbound session is kept while any forwarded value
  is good, past the assertion's expiry and the hour kept after it.
- **`to`**: the host exactly, `*` in the path alone matching any run of
  characters, `/` included; a pattern without `*` matches as an
  `http.endpoints` entry does (its path and every path under it); a URL
  with a dot-segment or userinfo matches nothing; the query is not matched.
  At load an MCP server's endpoint must match a pattern (it is the URL
  every call goes to); an `http.endpoints` entry's must *reach* one — match
  it, or be at or above the path where a pattern's fixed part begins — so
  `endpoint: https://api.atlassian.com/ex/jira` serves
  `https://api.atlassian.com/ex/jira/*`. Each request URL is held to `to`
  again before it is sent.
- **Who may spend it**: the run or turn acts through an inbound session
  (`it_…`) of the `from` issuer, and its principal is that session's.
  Work a subagent asked for spends none (`no_delegation`), as an RFC 0044
  template's default `subagents: none` would have it. A session gone (a
  restart, `auth.sessions.revoke`, pruning) is `subject_expired`: the
  caller sends the value again.
- **MCP servers** reuse the delegation supervisor as `ServerKind::Forwarded`
  (so `xaa` is required; refused by name without it, while `http` forwarding
  needs only `a2a` + `oauth`). Its admission reads the caller's session and
  synthesises a grant and a template of the server alone (`subagents:
  none`, `approvers: [principal]`) so the routing, hiding, taint and
  consent machinery apply unchanged; its "mint" presents the held value on a
  pooled connection of that caller's session alone, re-read at every call.
  No seal key is asked for when forwarding servers are all the supervisor
  has. A forwarding server needs `tools_file` — no enrolment lists its
  tools — and a trifecta tag. A 401 or 403 is
  `delegation_rejected_by_resource`, not retried.
- **Claims** may not be named `principal` or `labels` (the `caller`
  object's own keys). A run copies them at its start into its durable
  record (`RunState.caller`): they are context, the same for the whole run
  and across a restart; the session's copy stays in memory. A turn reads
  them from its session each time its prompt is built.
- A served document may not declare `kind: forwarded`
  (`document_may_not_forward`).

## 6. Routed messages

An `a2a` start node today fires only on agentd's command extension. It
gains `match`, a CEL condition over a core A2A message:

```yaml
start:
  kind: a2a
  match: 'data.invocationType == "ISSUE_ASSIGNMENT"'
```

The condition reads `message` (the A2A message as the SDK parsed it),
`text` (its text parts joined), `data` (its first DataPart's object),
`metadata` and `caller` (principal id, labels, `caller.<claim>`). A
plain message is offered to the `match` nodes in declaration order; the
first that matches starts its workflow, whose task is the A2A task and
whose finish output is its artifact. No match is a conversation turn, as
today. A command DataPart (`agentd` key) never reaches `match`. The
caller's grants still decide: a match the principal may not run is
`-31403` `PERMISSION_DENIED`, never a fallback to a turn. Under
`a2a.inbound_tokens`, a routed message needs the scope its workflow's skill
(`workflow:<name>`) maps to, and one that becomes a turn `conversation`.

As built: steps live in a sorted map, so within one workflow the order is
by node id; across workflows it is the configuration's. A `match` node's
`roles` filter rather than refuse. `match` excludes `command` and `schema`.
A step already waiting on the conversation takes a message first. A
routed node gone by the time it fires fails the task.

## 7. Workflows

- `a2a` start node: `match` (§6); its run sees `caller.*` (§5).
- `http` step and `mcp.tool` step: `auth: {kind: forwarded, …}` (§5).
- `webhook` start node: `auth: {jwt: {issuer}}` takes an assertion issuer
  (§3).
- No new node kinds: each capability is a field on an existing node.

## 8. Worked example: a Jira remote agent

Forge manifest (the operator's Forge app; no code):

```yaml
modules:
  rovo:agentConnector:
    - key: agentd
      name: agentd
      description: Works Jira issues.
      productContexts: [jira]
      protocols:
        agent2Agent:
          version: "1.0"
          jsonRpcTransport: {endpoint: agentd-a2a, streaming: true}
  endpoint:
    - key: agentd-a2a
      remote: agentd
      route: {path: "/?A2A-Version=1.0"}
      auth: {appUserToken: {enabled: true}}
remotes:
  - key: agentd
    baseUrl: https://agentd.example.com
permissions:
  scopes: [read:jira-work, write:jira-work]
```

agentd:

```yaml
a2a:
  listen: https://0.0.0.0:8443
  url: https://agentd.example.com
  inbound_tokens:
    - name: jira
      profile: assertion
      issuer: forge/invocation-token
      jwks_uri: https://forge.cdn.prod.atlassian-dev.net/.well-known/jwks.json
      audiences: ["ari:cloud:ecosystem::app/<app-id>"]
      tenant_claim: /app/installationId
      subject_claim: /principal
      require_user_token: false
      forward:
        user: {header: x-forge-oauth-user, ttl: 4h, to: ["https://api.atlassian.com/ex/jira/*"]}
      claims: {api_base: /app/apiBaseUrl}
  principals:
    - match: {token_iss: forge/invocation-token}
      role: agent
      blocking_wait: 45s
```

Whether Jira sends `A2A-Version`, and whether Forge accepts a query
string in `route.path`, are not stated in Atlassian's documentation; the
example covers both. Verifying against a live Jira site is the user's
step (§10).

## 9. Not in scope

- **A2A 0.3.** Atlassian's A2A Gateway (agentd as a client of Rovo) needs
  0.3.0 with dynamic client registration; agentd speaks 1.0 through the
  official SDK. A separate decision.
- **The HTTP+JSON/REST and gRPC bindings.**
- **Vendor presets.** No `profile: forge`; §8 is documentation.

## 10. Phasing

| Phase | Scope | Exit |
|---|---|---|
| P1 | §3 (listener and webhooks), §4.1–4.3, docs, an e2e that signs assertions with a local key set and drives `SendMessage`, `GetTask` and a stream | gate green, pushed — **built 2026-12-06**, awaiting push |
| P2 | §5 forwarded credentials and caller claims, on MCP servers and `http` steps | gate green, pushed — **built 2026-12-06** |
| P3 | §6 routed messages | gate green, pushed — **built 2026-12-06** |
| User | deploy the §8 Forge app to a Jira site and assign an issue | live interop recorded here |

## 11. Limits

| What | Value |
|---|---|
| Assertion lifetime | `max_token_age`, default 1 h, at most 24 h |
| Forwarded credentials per issuer | 8 |
| A forwarded value | 16 KiB |
| `to` patterns per credential | 16 |
| `claims` per issuer | 16 |
