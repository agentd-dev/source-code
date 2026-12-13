# Run agentd as a zero-trust agent harness

A zero-trust deployment grants nothing for being on a network: every caller
proves who it is on every request, gets only what it needs, and every
destination is declared. This guide shows how agentd maps to those
principles, turns the posture on with one setting that refuses any
configuration breaking it, and names what agentd cannot enforce on its own.
It is for platform and security engineers deploying an agent beside other
workloads under a zero-trust policy. [Harden a deployment](harden.md) is the
general checklist; this page is that checklist read against zero trust.

## Turn the posture on

agentd's defaults are built for one developer on one machine, and one of
them is the opposite of zero trust. A TCP listener bound to loopback with no
credential treats every local request that carries no `Origin` as the
operator. Being on the machine is the authorization there
([The implicit operator](security.md#the-implicit-operator)). Every local
account and every process in the same network namespace gets the operator's
power.

`security.zero_trust: true` (or `--zero-trust`, or `AGENTD_ZERO_TRUST=true`)
makes the posture a property the load proves:

- A configuration that leaves any trust implicit is refused. agentd exits
  `2` before any side effect, and lists every refusal at once, each naming
  the setting that ends it.
- `agentd --validate-config` reports the same refusals, so CI catches them
  before a deploy.
- A reload that would break the posture is refused, and the running
  configuration stays in force. The setting itself is restart-only, so a
  reload cannot turn it off.
- An instruction document cannot loosen anything: every setting the switch
  judges is the operator's alone.

## How agentd maps to zero trust

| Principle | What agentd does |
|---|---|
| No trust from network location | A listener bound beyond loopback refuses to start without client authentication, and plaintext is loopback-only. A connection from `127.0.0.1` on a wildcard bind grants nothing. A browser is never the implicit operator. |
| Every request authenticated | mTLS certificates, WIMSE workload proofs (a signature or a WPT on each request), bearers, enterprise access tokens and signed-in sessions. Credentials are checked before the request body is read. |
| Identity by workload, not address | WIMSE and SPIFFE: agentd proves which workload it is on its outbound calls, and admits callers by their workload identifier ([Workload identity with WIMSE](wimse.md)). |
| Least privilege | Principal rules give each caller a role and explicit grants. Tool allow-lists per MCP server, policies on each call, grants per subagent. An instruction document can only narrow what the operator declared. |
| Every destination declared | `security.egress: closed` makes the operator's sections an allow-list, checked at load and again before each connection. |
| Assume breach | The Rule of Two refuses an agent that holds outside input, sensitive data and egress at once. Results read back are withheld, outside input taints the run that reads it, and approvals stay with people. |
| Verify what the agent runs | A signed instruction pinned to its publisher, a cosign-checked OCI artifact, workflow definitions the agent cannot rewrite. |
| Credentials never reach the model | Secrets are references resolved at the edge. WITs, keys, WPTs, signatures and forwarded tokens never enter a model's context, a tool result, a log line or a trace. |
| Every action attributed | Each run belongs to the principal that started it or to the autonomous actor. The audit trail records who did what, on whose authority. |

## A zero-trust configuration

This is an issue-triage agent in a SPIFFE trust domain. It gets its identity
from the SPIRE agent, calls its tracker as that workload and requires a
signed answer, and admits one other workload, the dispatcher, which may only
send it messages and read its tasks. The operator reaches it over TLS with a
bearer. It dials only what it declares, asks a person before it posts, and
keeps an audit trail.

```yaml
# needs: ./triage.md
agent:
  name: triage
  instruction:
    file: triage.md
  approval: ask
  ask_human_unowned: gate

intelligence:
  endpoints: https://api.openai.com/v1/chat/completions
  token: "{{secret:OPENAI_API_KEY}}"
  models:
    smart: { model: gpt-5.1 }
  roles:
    turn: smart
    approve: smart

wimse:
  identity:
    workload_api:
      socket: unix:///run/spire/agent.sock
      spiffe_id: spiffe://prod.example.com/agents/triage
  trust_domains:
    - name: prod.example.com
      keys: workload_api
  audiences: [https://triage.prod.example.com]

mcp:
  servers:
    - name: tracker
      ns: tracker
      endpoint: https://tracker.prod.example.com/mcp
      tags: { "*": [untrusted_input, egress] }
      auth: { kind: wimse, sign_response: true }
      allow: ["get_*", "list_*", "search_*", "add_comment", "set_labels"]

security:
  egress: closed
  post_quantum: required
  policies:
    - match: { tool: "tracker.add_comment" }
      action: ask
      question: "Post this comment? {{args}}"
      timeout: 30m
      on_timeout: deny
    - match: { tags: [egress], caller: [subagent] }
      action: deny
  workflows:
    immutable: true
  zero_trust: true

a2a:
  listen: https://0.0.0.0:8443
  url: https://triage.prod.example.com
  bearer: "{{secret:AGENTD_OPERATOR_TOKEN}}"
  tls:
    cert: /etc/agentd/tls/server.crt
    key: /etc/agentd/tls/server.key
  principals:
    - id: dispatcher
      match: { workload: "spiffe://prod.example.com/dispatch/*" }
      role: agent
      grants: [message.send, tasks.get]

store:
  kind: file
  file: { path: /var/lib/agentd/triage }

observability:
  audit:
    sink: [log, store]
```

Save the agent's instruction as `triage.md`, set the two referenced secrets
in the environment, and validate:

```sh
agentd --validate-config --config agentd.yaml
```

The last line of the output is the verdict:

```text
{"event":"config.valid","files":["agentd.yaml"]}
```

The TLS files are read and the Workload API is dialled when the daemon
starts, not at validation. Change `security.egress` to `open` and the
verdict becomes a refusal that names it:

```text
{"event":"config.invalid","msg":"security.zero_trust: security.egress is open, so agentd dials any destination — set `security.egress: closed` and declare each endpoint in its section"}
```

## What the switch refuses

| Refused | The implicit trust | What ends it |
|---|---|---|
| A TCP A2A listener with no credential | the implicit operator: being on the machine | `a2a.bearer`, a principal rule, `a2a.tls.client_ca`, `a2a.device_grant`, or a `unix://` listener |
| A plaintext `http://` A2A or webhook listener, loopback included | the local network | `https://` with TLS, or `unix://` for A2A |
| An `a2a.principals` rule that matches `any` caller with a role | a caller that proved nothing | match by `bearer_ref`, certificate, token issuer or `workload` |
| A webhook route with no verifier, or `webhooks.default_auth.none` | whoever reaches the port | `auth` on the route (`hmac`, `bearer`, `header`, `jwt` or `workload`), or `webhooks.default_auth` |
| `security.egress: open` | any destination | `security.egress: closed`, every endpoint declared |
| `security.post_quantum: preferred` (the default) | that no one records traffic today to decrypt it later | `security.post_quantum: required` |
| A plaintext `http://` outbound endpoint, loopback included | the path to a local service | `https://` |
| `security.allow_trifecta` | that the model will not be steered | split the servers |
| `security.exec.enabled` | local commands outside every check | leave it off |
| `agent.approval: accept` | the agent's own recommendation | `ask`, or `auto` (a judge model, marked as such) |
| `security.workflows.immutable: false` | the agent rewriting its own workflows | `true` |
| No audit sink | actions nobody can attribute | `observability.audit.sink` or `.chain` |
| An instruction from a URL, a registry or an OCI artifact that nothing verifies | someone else's bytes | `agent.instruction.trust`; for OCI, a `@sha256:` digest or `cosign_key` |

A webhook route defined outside the configuration, in a workflow file, a URL
or the store, is judged when the webhook listener builds it. A route with no
verifier there stops the daemon with exit `2` and the route named.

## Authenticate every caller

Close the implicit operator on every listener. Pick one per listener:

- **A remote or shared listener:** an `https://` bind with `a2a.bearer`,
  `a2a.inbound_tokens`, `wimse.trust_domains` or `a2a.tls.client_ca`. The
  load refuses a non-loopback bind with none of them.
- **A loopback listener:** configure a credential anyway. Adding the first
  principal rule, a bearer, a client CA or the device grant ends the
  implicit operator. Under the switch, serve it over TLS too.
- **Same host only:** `a2a.listen: unix:///run/agentd/a2a.sock`. The kernel
  checks the peer's uid, and only the daemon's own uid (or root) is the
  operator. Set the socket's directory permissions to match.

A verified workload gets a role only from a `match.workload` rule. It is
never the implicit operator, even on a loopback bind with no rules. People
sign in with the [device grant](security.md#the-device-grant) or an
enterprise access token, and each is held to an accountable name.

Authenticate every webhook route too: HMAC over the raw body, a bearer, a
person's access token (`auth.jwt`) or a workload (`auth.workload`). A route
with `auth: {workload: "spiffe://prod.example.com/warehouse/*"}` accepts
only a delivery whose WIMSE proof verifies as a workload that pattern
admits ([Admit only named workloads on a route](wimse.md#admit-only-named-workloads-on-a-route)).
A non-loopback `webhooks.listen` refuses to start without auth on every
route, and under the switch a loopback one does too
([Inbound webhooks](security.md#inbound-webhooks)).

## Grant the least each caller needs

A principal rule is a role and a list of grants. Give a workload the methods
its job uses (`message.send`, `tasks.get`) and nothing else. A rule that
matches every caller (`any`) can never carry the operator role; the load
refuses it.

The same holds inward. Each MCP server's `allow` is a ceiling on the tools
the agent sees from it. `security.policies` puts a verdict on each call and
its arguments: allow, deny or ask a person. A subagent spawned with a
`tools:` grant gets that grant for every tool class. A served document's
servers can only narrow the operator's `allow` for the same endpoint, never
widen it ([Capability scoping](security.md#capability-scoping)).

## Declare every destination

`security.egress: closed` turns the operator's sections into an allow-list:
MCP servers, model providers, A2A peers, push targets, HTTP endpoints, fetched
instructions and skills. Each dial is matched on scheme, host, port and a path
prefix, at load and again before the connection
([Operator endpoints and closed egress](security.md#operator-endpoints-and-closed-egress)).
There is no exception list: to allow an endpoint, declare it, which is the
reviewable change.

`security.post_quantum: required` makes every TLS connection, in and out,
agree its keys with the post-quantum hybrid X25519MLKEM768 (or
secp256r1MLKEM768) over TLS 1.3, and refuses a peer that cannot. Without it
agentd still offers the hybrid first, but a peer without ML-KEM gets a
classical key exchange, and traffic recorded today could be decrypted by a
future quantum computer. The major model APIs and CDNs accept the hybrid; an
internal service whose TLS library predates it does not, so check those
before you require it.

Outbound, prefer a workload identity to a shared secret. With
`auth: { kind: wimse }`, every request to an MCP server, an HTTP endpoint or
an A2A peer is signed with agentd's WIT, for that method, path and body,
with a one-minute lifetime and a fresh nonce. `sign_response: true` fails a
call whose answer the callee did not sign.

## Assume the agent is steered

Treat every model output as possibly written by an attacker who controls the
outside input the agent read. agentd's answers:

- **The Rule of Two.** Tag each MCP server with what it can do:
  `untrusted_input`, `sensitive`, `egress`. An agent that would hold all
  three is refused at load. Leave `security.allow_trifecta` unset
  ([Tool tags and the Rule of Two](security.md#tool-tags-and-the-rule-of-two)).
- **Approvals stay with people.** `agent.approval: ask` and policies with
  `action: ask` route the decision to a person. A judge model never decides
  over outside input.
- **Leave `exec` off.** A local command runner is `sensitive` and `egress` on
  its own, and what it starts is outside every check on this page. The
  release binary does not include it.
- **Secrets as references.** Write each one as `{{secret:NAME}}` or
  `{{secret-file:PATH}}`. The model sees the reference, never the value.

## Verify what the agent runs

The instruction is the agent's standing policy, so whoever controls it
controls the agent. Pin it: `agent.instruction.trust` with the publisher and
its author keys refuses an unsigned document or one signed by anyone else,
and an OCI source can be pinned by digest and checked with cosign
([Pin where the instruction comes from](harden.md#pin-where-the-instruction-comes-from)).
`security.workflows.immutable: true` keeps the agent from rewriting its own
workflows.

## Record who did what

Every run belongs to a principal: the caller that sent the message, the
person whose token a webhook carried, or the autonomous actor for schedules
and streams. A `principal` key in a payload is what the sender wrote and is
never the run's authority. `observability.audit.sink` records each action
with that principal and the authority it acted on
([The audit chain](security.md#the-audit-chain)).

## What agentd cannot enforce

Zero trust is an architecture, and agentd is one component of it. State
these limits in your review:

- **The network around it.** `security.egress: closed` binds the dials
  agentd makes from configuration. It does not bind an MCP server agentd
  starts, or anything a compromised server reaches on its own. Put a
  NetworkPolicy or firewall around the process.
- **Telemetry and credential plumbing.** Closed egress does not cover
  `observability.otel.endpoint`, OAuth token and discovery endpoints, the AWS
  metadata and STS endpoints, or the AAuth Agent Provider and Person Server.
  Allow them at the network layer by name.
- **The sandbox.** agentd has no seccomp profile, namespaces or chroot of its
  own. Run it as a non-root user with a read-only root filesystem, dropped
  capabilities and resource limits
  ([Run agentd in a sandbox](harden.md#run-agentd-in-a-sandbox)).
- **Data flow.** Taint is tracked per stream and per server. Memory and
  artifacts are not traced.
- **A same-uid process.** On a unix listener, a process running as the
  daemon's uid is the operator in every sense.
- **Who wrote the operator's own files.** A local instruction file or folder,
  and the configuration itself, are the operator's. The switch verifies
  documents from elsewhere; it does not sign what is on the disk.

The full list is in
[What agentd does not protect against](security.md#what-agentd-does-not-protect-against).

## Next steps

- [Workload identity with WIMSE](wimse.md): the identity, the proofs and the
  trust domains in full.
- [Harden a deployment](harden.md): the general checklist, item by item.
- [Security model](security.md): the threat model and every guarantee.
- [Authenticate to services](authentication.md): every outbound credential
  kind.
