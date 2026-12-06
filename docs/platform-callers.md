# Accept calls from a work platform

Work platforms host other people's agents: they show a remote agent in
their own UI and call it over A2A when a person assigns it work. The
platform, not the person, is the caller on the wire, and it proves itself
with a short-lived JWT it signs for each request. This page shows how to
configure agentd's A2A listener to accept those calls, who the caller is
once it is accepted, and what the listener refuses.

agentd has no code for any one platform. A platform is described by data:
its issuer, its key set, its audience and where its token names the tenant
and the person.

## How a platform calls

A platform that calls a remote agent signs a JWT for each request, a JWT
assertion in the sense of RFC 7523 §3, and sends it as
`Authorization: Bearer`. The assertion differs from an access token in
every way an access-token check looks at: its issuer may be no URL, it
publishes no OAuth metadata, its key set sits on another origin, and it
names no client and no scope. So agentd checks it under its own profile,
`profile: assertion`, rather than loosening the access-token rules.

```mermaid
sequenceDiagram
    participant P as Platform
    participant K as Platform key set
    participant L as agentd listener
    L->>K: GET jwks_uri at start (pinned, no metadata)
    K-->>L: the platform's public keys
    P->>L: SendMessage, Authorization: Bearer <signed assertion>
    L-->>P: the task, as the tenant or person the assertion names
    P->>L: GetTask, with a fresh assertion
    L-->>P: the same tenant's task
```

## Configure the listener

This configuration takes a platform's assertions on a public HTTPS
listener. The issuer is the listener's only client authentication: no
`a2a.bearer`, no client CA and no `a2a.resource` are needed.

```yaml
# needs: ./tls/cert.pem, ./tls/key.pem
agent:
  name: issues
  instruction: Work the issues you are assigned, and report what you did.
intelligence:
  endpoints: https://api.openai.com/v1/chat/completions
  model: gpt-5.1
  token: "{{secret:OPENAI_API_KEY}}"
a2a:
  listen: https://0.0.0.0:8443
  url: https://agent.example.com:8443
  tls:
    cert: ./tls/cert.pem
    key: ./tls/key.pem
  inbound_tokens:
    - name: platform
      profile: assertion
      issuer: platform/invocation-token
      jwks_uri: https://keys.platform.example/.well-known/jwks.json
      audiences: ["urn:platform:app:8db3"]
      tenant_claim: /app/installationId
      subject_claim: /principal
      require_user_token: false
      max_token_age: 5m
  principals:
    - match: {token_iss: platform/invocation-token}
      role: agent
      blocking_wait: 45s
```

The keys that matter:

| Key | What to set |
|---|---|
| `issuer` | the token's `iss`, exactly. Any string the platform uses (a StringOrURI), a URL or not |
| `jwks_uri` | where the platform publishes its public keys. Required, `https`, on any origin. agentd reads no metadata |
| `audiences` | the `aud` value or values the platform names your agent by. Required |
| `tenant_claim` | where the token names the platform's tenant (an installation, a site, a workspace). Required |
| `subject_claim` | where the token names the person, when there is one. Default `/sub` |
| `require_user_token` | `false` when the platform may call with no person; then the tenant is the caller |
| `max_token_age` | the longest an assertion may live, `exp` minus `iat`. Default `1h`, at most `24h` |

`tenant_claim` and `subject_claim` are a top-level claim name or an RFC 6901
JSON Pointer into nested claims: `/app/installationId` reads
`{"app": {"installationId": "…"}}`. A pointer writes `~` as `~0` and `/` as
`~1`. Every key is listed in the
[A2A API reference](a2a-reference.md#listener-settings).

## What the listener checks

An assertion is checked rule by rule, and every rule refuses rather than
warns. A refusal is a `401` whose challenge says `invalid_token`, logged with
the reason and never with the token.

| Rule | Assertion profile |
|---|---|
| issuer | the token's `iss` equals `issuer` byte for byte |
| keys | only the pinned `jwks_uri`; `jku`, `x5u`, `jwk` and `x5c` in the header are never read; `kid` only picks among the pinned keys |
| algorithm | `RS256` or `ES256` by default (`algs` may add `EdDSA`); `none` and every HMAC algorithm are refused |
| `typ` | absent or `JWT`; an `at+jwt` is an access token and is refused unless `typ` lists it |
| `crit` | refused |
| `aud` | one of `audiences` |
| `exp` | required, with 60 seconds of skew |
| `nbf`, `iat` | checked when present |
| lifetime | `exp − iat`, or `exp − now` without `iat`, at most `max_token_age` |
| tenant | `tenant_claim` resolves to a non-empty string |
| person | `subject_claim`, when present, resolves to a non-empty string |
| client, scopes | not read |

The keys are read at start and again when a token names a key the cached set
lacks, at most every 30 seconds. While they are not loaded, every assertion
is a `401`.

## Who the caller is

An assertion whose subject claim names a person is that person in the
platform's tenant: `user:assertion:<iss>#<tenant>/<subject>`. One with no
person names the tenant itself, `agent:assertion:<iss>#<tenant>`, when
`require_user_token` is `false`; otherwise it is refused. A tenant holding a
`/` is written with it escaped, so the tenant and the person never run
together.

Every request one tenant's platform makes is the same caller, whichever
assertion it carries: a task it started with one assertion is visible to
`GetTask` with the next, and another tenant's assertion does not see it.

A principal rule names the platform's callers as it names an
authorization server's: `match.token_iss` with the issuer, `role` `user` or
`agent`, and `match.sub` to narrow by person. Its `grants`, `labels`,
`quotas` and `blocking_wait` apply to the callers it names. The scopes an
access token carries do not exist here; narrow a platform's reach with the
rule's role and grants.

The agent card declares the issuer as an HTTP bearer scheme whose
`bearerFormat` is `JWT`, under its `name`, once its key set is loaded. The
listener's RFC 9728 protected-resource metadata lists authorization servers
only, so an assertion issuer never appears in it.

## Fit the platform's timeouts

A platform holds a non-streaming `SendMessage` for a fixed time and then
gives up on it. Set the rule's `blocking_wait` below that time: the send
answers with the task as it stands, still working, and the platform follows
it with `GetTask`. A2A 1.0 §3.2.2 permits this. The rule's value overrides
`a2a.blocking_wait` for the callers it names; `returnImmediately` stays the
caller's own choice.

An assertion proves the request it came with. Its expiry bounds when it may
be presented, not how long the work takes, so a blocking send or a stream
that outlives the assertion is not cut.

## Put the version on the URL

A2A 1.0 requires the protocol version on every request, as the
`A2A-Version` header or as a request parameter. A platform whose route
cannot set a header can put it on the URL it is configured with:

```text
https://agent.example.com:8443/?A2A-Version=1.0
```

With no header, the parameter is read as the header. A request that carries
both must give the same version in each, or it is refused with
`VersionNotSupportedError` (`-32009`).

## Start a workflow from a platform's lifecycle call

A platform that calls a webhook when an app is installed or removed can sign
those calls with the same kind of assertion. A webhook start node's
`auth.jwt` takes the assertion issuer, checked for the webhook's own
`audience` (never one of the listener's), within its `max_lifetime`, and
with a `jti` that is never accepted twice.

```yaml
# fragment: under workflows: — beside the configuration above and a webhooks.listen
- name: installed
  steps:
    start:
      kind: webhook
      path: /platform/installed
      auth:
        jwt:
          issuer: platform/invocation-token
          audience: https://agent.example.com/platform/installed
    work:
      kind: agent
      instruction: "A tenant installed the app: {{steps.start.output}}"
      depends_on: [start]
    done: {kind: finish, depends_on: [work]}
```

## Example: a Jira remote agent

> **Note.** This is an example of the configuration above for one platform.
> agentd has no Jira or Forge code; the platform is described by data.
> Whether Jira sends `A2A-Version`, and whether Forge accepts a query string
> in `route.path`, are not stated in Atlassian's documentation, so the
> example covers both. Verify it against a Jira site before you rely on it.

Jira calls a remote agent declared by a Forge app's
`rovo:agentConnector` module. It signs each call with a Forge Invocation
Token: an RS256 JWT whose `iss` is `forge/invocation-token`, whose `aud` is
the app's ARI, with the installation in `app.installationId` and the person,
when there is one, in `principal`.

The Forge manifest (in the operator's Forge app; no code):

```yaml
# fragment: a Forge app manifest, not an agentd configuration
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

The agentd side:

```yaml
# fragment: under a2a: — beside a listener as in "Configure the listener"
inbound_tokens:
  - name: jira
    profile: assertion
    issuer: forge/invocation-token
    jwks_uri: https://forge.cdn.prod.atlassian-dev.net/.well-known/jwks.json
    audiences: ["ari:cloud:ecosystem::app/<app-id>"]
    tenant_claim: /app/installationId
    subject_claim: /principal
    require_user_token: false
principals:
  - match: {token_iss: forge/invocation-token}
    role: agent
    blocking_wait: 45s
```

Jira holds a non-streaming send for 55 seconds, so a 45-second
`blocking_wait` answers before it gives up.

## Limits

| What | Value |
|---|---|
| An assertion | 16 KiB; times checked with 60 s of skew |
| Assertion lifetime | `max_token_age`: default 1 h, at most 24 h |
| The key set | kept an hour; read again when a token names a key it lacks, at most every 30 s |
| Inbound sessions | 4096, each kept an hour past its assertion's expiry |

agentd does not take credentials a platform forwards for calling it back,
and does not route a platform's structured message to a workflow by its
content; a message is a conversation turn, or a command.

## Next steps

- [The A2A channel](a2a.md#enterprise-access-tokens) — how the listener
  names callers, access tokens and assertions side by side.
- [A2A API reference](a2a-reference.md#listener-settings) — every
  `a2a.inbound_tokens` key and every refusal.
- [Harden a deployment](harden.md) — what else a public listener needs.
