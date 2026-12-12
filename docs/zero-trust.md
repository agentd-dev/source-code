# Run agentd as a zero-trust agent harness

A zero-trust deployment grants nothing for being on a network: every caller
proves who it is on every request, gets only what it needs, and every
destination is declared. This guide shows how agentd maps to those
principles, gives one complete configuration that holds to them, and names
what agentd's defaults trust and what agentd cannot enforce on its own. It is
for platform and security engineers deploying an agent beside other
workloads under a zero-trust policy. [Harden a deployment](harden.md) is the
general checklist; this page is that checklist read against zero trust.

## Zero trust is a posture you configure

agentd's defaults are built for one developer on one machine, and one of
them is the opposite of zero trust. A TCP listener bound to loopback with no
credential treats every local request that carries no `Origin` as the
operator. Being on the machine is the authorization there, and the load
warns that it is ([The implicit operator](security.md#the-implicit-operator)).
Every local account and every process in the same network namespace gets
the operator's power.

Everything else on this page is already enforced or available. You reach
the posture by closing that one default and setting the options below.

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
starts, not at validation.

## Authenticate every caller

Close the implicit operator on every listener. Pick one per listener:

- **A remote or shared listener:** an `https://` bind with `a2a.bearer`,
  `a2a.inbound_tokens`, `wimse.trust_domains` or `a2a.tls.client_ca`. The
  load refuses a non-loopback bind with none of them.
- **A loopback listener:** configure a credential anyway. Adding the first
  principal rule, a bearer, a client CA or the device grant ends the
  implicit operator.
- **Same host only:** `a2a.listen: unix:///run/agentd/a2a.sock`. The kernel
  checks the peer's uid, and only the daemon's own uid (or root) is the
  operator. Set the socket's directory permissions to match.

A verified workload gets a role only from a `match.workload` rule. It is
never the implicit operator, even on a loopback bind with no rules. People
sign in with the [device grant](security.md#the-device-grant) or an
enterprise access token, and each is held to an accountable name.

Authenticate every webhook route too: HMAC over the raw body, a bearer, a
person's access token (`auth.jwt`) or a WIMSE proof. A non-loopback
`webhooks.listen` refuses to start without it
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

The full list is in
[What agentd does not protect against](security.md#what-agentd-does-not-protect-against).

## Next steps

- [Workload identity with WIMSE](wimse.md): the identity, the proofs and the
  trust domains in full.
- [Harden a deployment](harden.md): the general checklist, item by item.
- [Security model](security.md): the threat model and every guarantee.
- [Authenticate to services](authentication.md): every outbound credential
  kind.
