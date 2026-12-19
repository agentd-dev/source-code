// SPDX-License-Identifier: AGPL-3.0-only
//! The extension registry: every extension agentd declares, the methods and
//! the core methods each one applies to, and the `A2A-Extensions` negotiation
//! that activates them — per request, and only by the header.

use serde_json::{Value, json};

use super::methods::{Route, SpecMethod};
use super::ops::{
    Floor, OPERATOR_METHOD_PREFIX, Reply, op_spec, operator_method, operator_vocabulary,
    static_vocabulary,
};
use crate::a2a::errors::{self, reason};
use crate::config::settings::Settings;

// ── A2A extensions (spec: docs/a2a-extensions.md) ───────────────────────────
//
// Anything agentd speaks beyond the core protocol is declared as an
// `AgentExtension` on the card, identified by a URI. The URIs carry no
// version: A2A 1.0.1 §4.6.3 only suggests one, and a version in an
// identifier agentd owns is a second name for the same thing. An
// incompatible change takes a NEW URI under a new name — never a `/vN`
// suffix — because §4.6.3/§5.8 say a URI's meaning MUST NOT change under a
// peer that already speaks it. Each URI is an exact identifier — neither
// case nor a trailing slash is forgiven — and it is also an address: A2A's
// extension guidance says a third-party extension's specification should be
// hosted at its URI, so agentd.dev serves each one's spec page there and its
// schema bundle at `<uri>/schema.json` ([`registry`] lists them).

/// The workload ops — starting a workflow, signalling one, talking to and
/// stopping a subagent, a child's reports home — invoked as a DataPart on
/// `SendMessage`. A profile extension: it adds no method and changes no
/// core structure, so it is never `required`, a client that ignores it can
/// still converse, and a stock A2A client sends it with the one method every
/// agent answers.
pub const COMMAND_EXTENSION: &str = "https://agentd.dev/a2a/ext/command";
/// The operator surface — the control plane and the reads — as A2A methods
/// of their own, `agentd.operator/<op>` ([`OPERATOR_METHOD_PREFIX`]): a call
/// on the instance is RPC, not a message to the agent.
pub const OPERATOR_EXTENSION: &str = "https://agentd.dev/a2a/ext/operator";
/// The observation feed, as an A2A method extension.
pub const EVENTS_EXTENSION: &str = "https://agentd.dev/a2a/ext/events";
/// The method [`EVENTS_EXTENSION`] declares, namespaced so it can never collide
/// with a method the specification defines later.
pub const EVENTS_METHOD: &str = "agentd.events/SubscribeToEvents";
/// The extension that declares agentd's own annotations on a task, so a peer
/// finds them under a URI it can look up rather than in ad-hoc metadata keys.
pub const TASK_ANNOTATIONS_EXTENSION: &str = "https://agentd.dev/a2a/ext/task-annotations";
/// A2A Structured Input (experimental, spec 1.0.0, RFC 0059 §3): a human
/// gate's answer schema as an `input_schema` DataPart of its
/// `input-required` status message, the answer as a `structured_input`
/// DataPart, a rejected answer's errors as a `validation_error` DataPart in
/// the JSON Schema Basic output format. Not agentd's URI — the A2A
/// project's, exactly as its spec writes it, the one name it accepts.
pub const STRUCTURED_INPUT_EXTENSION: &str =
    "https://github.com/a2aproject/experimental-ext-structured-input/tree/main/v1";
/// WIMSE workload authentication (RFC 0060): which proofs the listener
/// verifies — the `http-signature` profile no A2A security scheme can name
/// among them — and the trust domains whose workloads may present them. A
/// profile of the transport: no method, no message structure, never
/// required.
pub const WIMSE_EXTENSION: &str = "https://agentd.dev/a2a/ext/wimse";
/// The protocol binding a unix-socket interface declares on the card: JSON-RPC,
/// but over a path no `https://` URL can name.
pub const UNIX_BINDING: &str = "https://agentd.dev/a2a/binding/jsonrpc-unix";

/// The most `A2A-Extensions` tokens one request has considered. agentd
/// declares five; a header naming more than this is not a client asking for
/// what it speaks, and the listener does not spend a lookup on each.
pub const MAX_EXTENSION_TOKENS: usize = 32;
/// The longest token considered. A URI is an identifier, not a payload.
pub const MAX_EXTENSION_TOKEN_BYTES: usize = 512;

/// One extension agentd can declare. The registry: every URI, every method
/// and every rule about when an extension is in force is read from here, so
/// the card, the manifest, the route table and the negotiation cannot
/// disagree about any of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ext {
    Command,
    Operator,
    Events,
    TaskAnnotations,
    StructuredInput,
    A2ui,
    Wimse,
}

impl Ext {
    /// Every extension, in registry order — the order the card declares them
    /// in and the echo lists them in.
    pub const ALL: &[Ext] = &[
        Ext::Command,
        Ext::Operator,
        Ext::Events,
        Ext::TaskAnnotations,
        Ext::StructuredInput,
        Ext::A2ui,
        Ext::Wimse,
    ];

    /// The extensions agentd defines and agentd.dev publishes — a spec
    /// page and a schema bundle at each URI. The rest of [`Ext::ALL`] are
    /// other projects' extensions agentd implements, specified at their
    /// own URIs.
    pub const PUBLISHED: &[Ext] = &[
        Ext::Command,
        Ext::Operator,
        Ext::Events,
        Ext::TaskAnnotations,
        Ext::Wimse,
    ];

    /// The extension's URI. One exhaustive match, so a variant cannot be
    /// added without one.
    pub fn uri(self) -> &'static str {
        match self {
            Ext::Command => COMMAND_EXTENSION,
            Ext::Operator => OPERATOR_EXTENSION,
            Ext::Events => EVENTS_EXTENSION,
            Ext::TaskAnnotations => TASK_ANNOTATIONS_EXTENSION,
            Ext::StructuredInput => STRUCTURED_INPUT_EXTENSION,
            Ext::A2ui => crate::a2ui::EXTENSION,
            Ext::Wimse => WIMSE_EXTENSION,
        }
    }

    /// Whether the extension means anything on `route`. An extension a
    /// request names on a method it does not apply to is not activated
    /// there, so the echo never claims a behaviour the answer did not have.
    pub fn applies_to(self, route: Route) -> bool {
        // An extension applies to every method it declares.
        if let Route::Extension { ext_method } = route
            && owner_of(ext_method) == Some(self)
        {
            return true;
        }
        match self {
            Ext::Command => matches!(
                route,
                Route::Spec(SpecMethod::SendMessage | SpecMethod::SendStreamingMessage)
            ),
            // WIMSE is the transport's: verified before any method is.
            Ext::Operator | Ext::Events | Ext::Wimse => false,
            // Every answer that carries a Task: the sends, the task reads and
            // the cancel, a task stream, the feed's `task` events and the
            // Task an operator method that does work answers with. A Task's
            // status message is where a gate's `input_schema` part rides,
            // so Structured Input applies wherever annotations do.
            // A surface rides a task's status message, so A2UI applies
            // where Structured Input does.
            Ext::TaskAnnotations | Ext::StructuredInput | Ext::A2ui => match route {
                Route::Spec(m) => matches!(
                    m,
                    SpecMethod::SendMessage
                        | SpecMethod::SendStreamingMessage
                        | SpecMethod::GetTask
                        | SpecMethod::ListTasks
                        | SpecMethod::CancelTask
                        | SpecMethod::SubscribeToTask
                ),
                Route::Extension { ext_method } => {
                    ext_method == EVENTS_METHOD
                        || super::operator_op_of(ext_method).is_some_and(|s| s.reply == Reply::Task)
                }
            },
        }
    }

    /// The extension's public declaration: what it is, and nothing that
    /// varies with this instance's switches, its workflows or its callers.
    fn declaration(self) -> Value {
        let uri = self.uri();
        match self {
            // The vocabulary agentd CAN answer, not what this instance serves
            // or this caller may run: the same list on every public card, so
            // it says nothing about whether introspection is on or who may
            // drain.
            Ext::Command => json!({
                "uri": uri,
                "description": "The workload ops — start or signal a workflow, talk to or stop a \
                                subagent — invoked as a DataPart on SendMessage: \
                                {\"data\": {\"agentd\": {\"op\": \"…\", …}}}. \
                                The ops this caller may run are on the extended card.",
                "params": {
                    "dataPartKey": "agentd",
                    "schema": schema_of(uri),
                    "ops": op_entries(&static_vocabulary()),
                },
            }),
            Ext::Operator => json!({
                "uri": uri,
                "description": "The operator surface — the control plane and the reads — as \
                                JSON-RPC methods agentd.operator/<op>, whose params are the op's \
                                arguments. A read answers with its document, work with the Task \
                                it created. The methods this caller may call are on the extended \
                                card.",
                "params": {
                    "methodPrefix": OPERATOR_METHOD_PREFIX,
                    "schema": schema_of(uri),
                    "ops": op_entries(&operator_vocabulary()),
                },
            }),
            Ext::Events => json!({
                "uri": uri,
                "description": "The instance-wide observation feed display clients render. \
                                A2A has no instance feed, so the method is declared here.",
                "params": {"method": EVENTS_METHOD, "schema": schema_of(uri)},
            }),
            Ext::TaskAnnotations => json!({
                "uri": uri,
                "description": "agentd's facts about a task — what it is linked to, who started \
                                it, when, its status history, where a gate is announced — in \
                                the task's metadata under this URI.",
                "params": {"schema": schema_of(uri)},
            }),
            // The spec's own declaration: the draft agentd validates with.
            // Every instance can ask a person (`ask_human`, the `human`
            // node, approvals), so it is always declared, never required —
            // an extension-unaware client still answers with a DataPart.
            Ext::StructuredInput => json!({
                "uri": uri,
                "description": "Schema-based input requests: an INPUT_REQUIRED status message \
                                carries the answer's JSON Schema as an input_schema DataPart; \
                                the answer is a structured_input DataPart with the same id.",
                "params": {"jsonschema_draft": "2020-12"},
            }),
            // A2UI's own declaration (its A2A extension, "Agent Card"):
            // `params` is `agent_capabilities.json`'s `1.0` object. The
            // catalogs are the instance's, and whether it takes inline ones
            // its `a2ui.inline_catalogs` (`declarations` fills both in).
            // Never required: a client
            // without a renderer converses as before.
            Ext::A2ui => json!({
                "uri": uri,
                "description": "A2UI 1.0 surfaces: for a message whose metadata.a2uiRendererCapabilities[\"1.0\"] \
                                names a catalog listed here, the agent may answer with application/a2ui+json \
                                DataParts on its status messages, and takes the renderer's actions back.",
                "params": {
                    "supportedCatalogIds": [crate::a2ui::BASIC_CATALOG_ID],
                    "acceptsInlineCatalogs": false,
                },
            }),
            // The proofs and the trust domains are the instance's
            // (`declarations` fills them in from `wimse:`).
            Ext::Wimse => json!({
                "uri": uri,
                "description": "WIMSE workload authentication: a Workload Identity Token from a \
                                trust domain listed here, with a proof of possession — the \
                                http-signature profile (RFC 9421 signatures tagged \
                                wimse-workload-to-workload) or a Workload Proof Token \
                                (Authorization: WPT) — or a Workload Identity Certificate over \
                                mutual TLS. A caller that sets wimse-sign-response gets a signed \
                                answer.",
                "params": {
                    "schema": schema_of(uri),
                    "proofs": [],
                    "trustDomains": [],
                    "signedResponses": false,
                },
            }),
        }
    }

    fn bit(self) -> u8 {
        1 << (self as u8)
    }
}

/// The methods agentd answers that A2A does not define, each paired with the
/// extension that declares it and who may call it. Nothing may be served off
/// this list: the route table reads it, negotiation refuses each method unless
/// its extension is declared AND activated, and the authorization matrix
/// admits each caller by the row's floor — a row has to say who may call its
/// method, so adding one cannot open it to every named caller by default.
///
/// The feed's method, then one `agentd.operator/<op>` per operator op of
/// [`super::OPS`], whose floor is the op's: an operator method is that op,
/// and whoever may run the op — its floor, its role defaults, a grant naming
/// it — may call the method, and nobody else.
pub fn extension_methods() -> &'static [(&'static str, Ext, Floor)] {
    static METHODS: std::sync::LazyLock<Vec<(&'static str, Ext, Floor)>> =
        std::sync::LazyLock::new(|| {
            let mut v = vec![(EVENTS_METHOD, Ext::Events, Floor::AnyNamed)];
            for op in operator_vocabulary() {
                let Some(spec) = op_spec(op) else { continue };
                // Built once per process, for a fixed table: the names live
                // as long as the route table that hands them out.
                let name: &'static str = Box::leak(operator_method(op).into_boxed_str());
                v.push((name, Ext::Operator, spec.floor));
            }
            v
        });
    &METHODS
}

/// The extension that declares `method`, if one does.
pub fn owner_of(method: &str) -> Option<Ext> {
    extension_methods()
        .iter()
        .find(|(name, ..)| *name == method)
        .map(|(_, ext, _)| *ext)
}

/// Who may call extension method `method`, if it is one.
pub fn extension_floor(method: &str) -> Option<Floor> {
    extension_methods()
        .iter()
        .find(|(name, ..)| *name == method)
        .map(|(.., floor)| *floor)
}

/// One extension as an instance declares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Declaration {
    pub ext: Ext,
    /// A client that does not activate a required extension is refused with
    /// `-32008` on every method it applies to. None of agentd's is: each is
    /// something a client may ignore and still converse. (The card alone
    /// marks the wimse extension `required` when a WIMSE signature is the
    /// listener's only way in; it applies to no method, so nothing is
    /// refused by it — the transport's proof check is the gate.)
    pub required: bool,
}

/// What an instance declares, from the one switch that varies it:
/// the command, operator and task-annotations extensions always, events
/// while the feed is on.
///
/// Takes the switch rather than the settings because the listener asks with
/// what it SERVES: the feed is armed at spawn and `a2a.events` is
/// restart-only, so whether the listener holds a feed is the answer the card
/// gives too.
pub fn declared_when(events: bool) -> Vec<Declaration> {
    declared_with(events, false)
}

/// [`declared_when`], and the wimse extension while the instance accepts
/// WIMSE callers (`wimse`).
pub fn declared_with(events: bool, wimse: bool) -> Vec<Declaration> {
    Ext::ALL
        .iter()
        .copied()
        .filter(|e| *e != Ext::Events || events)
        .filter(|e| *e != Ext::Wimse || wimse)
        .map(|ext| Declaration {
            ext,
            required: false,
        })
        .collect()
}

/// Every extension THIS instance declares, in registry order.
///
/// The card is a promise, so an instance that serves no observation feed must
/// not advertise it — and the `--capabilities` manifest must say the same
/// thing, since a controller reads one and a peer reads the other.
pub fn declared_for(s: &Settings) -> Vec<Declaration> {
    declared_with(s.a2a.events.enabled, accepts_wimse(s))
}

/// Whether this instance accepts WIMSE callers: a build with WIMSE, and a
/// trust domain to verify them against.
pub fn accepts_wimse(s: &Settings) -> bool {
    cfg!(feature = "wimse") && !s.wimse.trust_domains.is_empty()
}

/// The URIs [`declared_for`] names, as the manifest lists them.
pub fn extensions_of(s: &Settings) -> Vec<&'static str> {
    declared_for(s).iter().map(|d| d.ext.uri()).collect()
}

/// The card's `capabilities.extensions`: each declared extension's public
/// declaration. The extended card narrows these to its caller.
pub fn declarations(s: &Settings) -> Vec<Value> {
    declared_for(s)
        .iter()
        .map(|d| {
            let mut v = d.ext.declaration();
            // The catalogs this instance holds: the basic catalog and the
            // operator's (`a2ui.catalogs`).
            if d.ext == Ext::A2ui {
                v["params"]["supportedCatalogIds"] = json!(s.a2ui.loaded.ids());
                v["params"]["acceptsInlineCatalogs"] = json!(s.a2ui.inline_catalogs);
            }
            if d.ext == Ext::Wimse {
                v["params"]["proofs"] = json!(s.wimse.proofs);
                v["params"]["trustDomains"] = json!(
                    s.wimse
                        .trust_domains
                        .iter()
                        .map(|t| &t.name)
                        .collect::<Vec<_>>()
                );
                v["params"]["signedResponses"] = json!(s.wimse.identity.is_some());
            }
            // proto3 JSON leaves a `false` out, and the card is canonicalised
            // through the SDK's type, so only a required one says so.
            if d.required {
                v["required"] = json!(true);
            }
            v
        })
        .collect()
}

/// The published schema of an extension: served next to its URI.
pub fn schema_of(uri: &str) -> String {
    format!("{uri}/schema.json")
}

// ── What agentd.dev publishes for each URI ──────────────────────────────────

/// The site every agentd URI lives under. A URI's path below it is where the
/// site serves its spec page, so the path is read off the URI rather than
/// kept beside it.
pub const URI_BASE: &str = "https://agentd.dev/";

/// The protocol bindings agentd defines: a spec page each, and no schema —
/// a binding carries the JSON-RPC binding's own messages.
pub const BINDINGS: &[&str] = &[UNIX_BINDING];

/// The last segment of an agentd URI: what `--extension-schema` takes and
/// what its spec file is named after.
pub fn name_of(uri: &str) -> &str {
    uri.rsplit('/').next().unwrap_or(uri)
}

/// Where an agentd URI's spec page is served on the site: the URI's path.
pub fn path_of(uri: &str) -> &str {
    uri.strip_prefix(URI_BASE).unwrap_or(uri)
}

impl Ext {
    /// The name `--extension-schema` takes: the URI's last segment.
    pub fn name(self) -> &'static str {
        name_of(self.uri())
    }

    /// The extension `name` names, matched exactly.
    pub fn of_name(name: &str) -> Option<Ext> {
        Ext::PUBLISHED.iter().copied().find(|e| e.name() == name)
    }

    /// The extension's schema bundle, published at [`schema_of`] its URI.
    /// Each is built by the module that owns what it describes, from the
    /// same values the listener checks against.
    pub fn schema_bundle(self) -> Value {
        match self {
            Ext::Command => super::ops::schema_bundle(),
            Ext::Operator => super::ops::operator_schema_bundle(),
            Ext::Events => super::events::schema_bundle(),
            Ext::TaskAnnotations => task_annotations_bundle(),
            Ext::Wimse => wimse_bundle(),
            // Specified and published upstream, at its URI: agentd serves no
            // bundle for it, and [`Ext::of_name`] never names it.
            Ext::StructuredInput | Ext::A2ui => Value::Null,
        }
    }
}

/// The schema bundle of the extension called `name`, or `None` when no
/// extension is — the binding included, which has a spec page and no bundle.
pub fn bundle_of(name: &str) -> Option<Value> {
    Ext::of_name(name).map(Ext::schema_bundle)
}

/// The normative spec of an agentd URI, as a path in agentd's source tree:
/// `docs/ext/<name>.md` for an extension, `docs/ext/binding-<name>.md` for a
/// binding. The site renders this file at the URI.
pub fn spec_doc(uri: &str) -> String {
    let name = name_of(uri);
    if BINDINGS.contains(&uri) {
        format!("docs/ext/binding-{name}.md")
    } else {
        format!("docs/ext/{name}.md")
    }
}

/// Every URI agentd publishes, as `agentd --extensions` prints it and
/// `tools/ci/gen-schemas.sh` writes it to `apps/site/lib/extensions.json`:
/// `[{uri, path, kind, required, spec, schema}]`, extensions in registry
/// order, then the bindings. `kind` is `extension` or `binding` — what the
/// site routes the page under; `required` is whether the card requires it
/// (a binding is chosen, never required); `schema` is `null` for a binding.
pub fn registry() -> Value {
    let extensions = Ext::PUBLISHED.iter().map(|e| {
        let uri = e.uri();
        json!({
            "uri": uri,
            "path": path_of(uri),
            "kind": "extension",
            // Read off the declarations rather than restated: whatever the
            // card says of the extension, the registry says too.
            "required": declared_when(true).iter().any(|d| d.ext == *e && d.required),
            "spec": spec_doc(uri),
            "schema": schema_of(uri),
        })
    });
    let bindings = BINDINGS.iter().map(|uri| {
        json!({
            "uri": uri,
            "path": path_of(uri),
            "kind": "binding",
            "required": false,
            "spec": spec_doc(uri),
            "schema": Value::Null,
        })
    });
    Value::Array(extensions.chain(bindings).collect())
}

/// The wimse extension's schema bundle: the `params` of its declaration.
pub fn wimse_bundle() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": schema_of(WIMSE_EXTENSION),
        "title": "agentd wimse",
        "description": format!(
            "The params of the {WIMSE_EXTENSION} declaration in an agent card's \
             capabilities.extensions: how a WIMSE workload authenticates to this agent."
        ),
        "type": "object",
        "required": ["proofs", "trustDomains", "signedResponses"],
        "properties": {
            "schema": {"type": "string", "format": "uri"},
            "proofs": {
                "description": "the proofs of possession the listener verifies: http-signature (draft-ietf-wimse-http-signature) and wpt (draft-ietf-wimse-wpt)",
                "type": "array",
                "items": {"enum": crate::config::settings::wimse::Proof::ALL.iter().map(|p| p.as_str()).collect::<Vec<_>>()},
                "uniqueItems": true,
            },
            "trustDomains": {
                "description": "the trust domains whose Workload Identity Tokens (and Workload Identity Certificates) are accepted",
                "type": "array",
                "items": {"type": "string"},
            },
            "signedResponses": {
                "description": "whether a caller whose signature sets wimse-sign-response gets a signed answer; when false it is refused 501 wimse-signed-response-unsupported",
                "type": "boolean",
            },
        },
        "additionalProperties": false,
    })
}

/// The task-annotations extension's schema bundle: the object a task carries
/// under `metadata[<uri>]`.
///
/// Written from the code that builds it (`a2a::wire::annotations`), which
/// always sets the link, the creation time and the status history, and the
/// rest only when the task has them.
pub fn task_annotations_bundle() -> Value {
    let string = || json!({"type": "string"});
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": schema_of(TASK_ANNOTATIONS_EXTENSION),
        "title": "agentd task-annotations",
        "description": format!(
            "agentd's facts about a task, carried in Task.metadata under \
             {TASK_ANNOTATIONS_EXTENSION} on an answer to a request that activated it."
        ),
        "type": "object",
        "required": ["link", "created", "statusHistory"],
        "properties": {
            "link": {
                "description": "what the task tracks: a workflow run, a subagent, or a conversation turn",
                "type": "object",
                "required": ["kind", "id"],
                "properties": {
                    "kind": {"enum": ["run", "subagent", "turn"]},
                    "id": string(),
                },
                "additionalProperties": false,
            },
            "created": {"type": "string", "format": "date-time"},
            "statusHistory": {
                "description": "every state the task has been in, oldest first",
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["state", "ts"],
                    "properties": {
                        "state": {"type": "string", "pattern": "^TASK_STATE_"},
                        "ts": {"type": "string", "format": "date-time"},
                    },
                    "additionalProperties": false,
                },
            },
            "principal": {"description": "who started the task", "type": "string"},
            "askChannel": {
                "description": "where an INPUT_REQUIRED gate is also announced: the channel of the instruction document's human it is addressed to",
                "type": "string",
            },
            "securityGate": {
                "description": "the INPUT_REQUIRED gate is one agentd raised itself — a security.policies ask, a Company's gate — never a model's ask_human or a workflow's human step; a client shows it with a badge no question text can earn",
                "const": true,
            },
            "consentGate": {
                "description": "the person's consent gate the task waits on (RFC 0044 §5.10): an action gate the person approves or denies with delegation.approve or delegation.deny — reading its nonce and argument hash from delegation.list — or a sign-in the IdP asked for, at start_uri or at verification_uri with user_code",
                "type": "object",
                "required": ["gate", "kind"],
                "properties": {
                    "gate": {"type": "string"},
                    "kind": {"enum": ["action", "authorize", "device"]},
                    "server": {"type": "string"},
                    "start_uri": {"type": "string"},
                    "verification_uri": {"type": "string"},
                    "user_code": {"type": "string"},
                    "expires_at": {"type": "integer"},
                },
                "additionalProperties": false,
            },
            "signIn": {
                "description": "where the person signs in at their IdP for the enrolment the task is (RFC 0044 §5.4): a single-use start link on the listener origin, good until expires_at (epoch ms), which their own browser opens — never the IdP's URL",
                "type": "object",
                "required": ["idp", "start_uri", "expires_at"],
                "properties": {
                    "idp": {"type": "string"},
                    "start_uri": {"type": "string"},
                    "expires_at": {"type": "integer"},
                },
                "additionalProperties": false,
            },
            "mcpSignIn": {
                "description": "the MCP server sign-in the task's gate is (RFC 0055): the mcp.servers entry, how the person signs in (device code or browser), where, and — for the device grant — the code they enter there",
                "type": "object",
                "required": ["server", "method", "url"],
                "properties": {
                    "server": {"type": "string"},
                    "method": {"enum": ["device", "browser"]},
                    "url": {"type": "string"},
                    "code": {"type": "string"},
                },
                "additionalProperties": false,
            },
            "command": {"description": "the command op that started the task", "type": "string"},
            "traceId": {
                "description": "the W3C trace id of the task's work, 32 lowercase hex digits",
                "type": "string",
            },
            "spanId": {
                "description": "the W3C span id the task's work is done in, 16 lowercase hex digits: the span a `traceparent` response header names",
                "type": "string",
            },
        },
        "additionalProperties": false,
    })
}

/// `[{op, reply}]` for `ops`, as the command extension's `params.ops` spells
/// them.
pub fn op_entries(ops: &[&str]) -> Vec<Value> {
    ops.iter()
        .map(|op| {
            let reply = match op_spec(op).map(|s| s.reply) {
                Some(Reply::Message) => "message",
                _ => "task",
            };
            json!({"op": op, "reply": reply})
        })
        .collect()
}

/// The extensions activated for one request: requested ∩ declared ∩ applies
/// to the method. Travels with the request to the runtime, which projects a
/// task's annotations only while task-annotations is in it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Active(u8);

impl Active {
    /// Nothing activated — every answer made outside a request.
    pub const NONE: Active = Active(0);

    pub fn contains(self, ext: Ext) -> bool {
        self.0 & ext.bit() != 0
    }

    fn with(self, ext: Ext) -> Active {
        Active(self.0 | ext.bit())
    }

    /// Exactly `exts`, for a test that stands in for the negotiation.
    #[cfg(all(test, feature = "a2a"))]
    pub(crate) fn of(exts: &[Ext]) -> Active {
        exts.iter().copied().fold(Active::NONE, Active::with)
    }

    /// The activated extensions, in registry order.
    pub fn exts(self) -> impl Iterator<Item = Ext> {
        Ext::ALL.iter().copied().filter(move |e| self.contains(*e))
    }

    /// The `A2A-Extensions` response value: the activated URIs, in registry
    /// order, `, `-joined — or `None`, which is no header at all rather than
    /// an empty one.
    pub fn echo(self) -> Option<String> {
        let uris: Vec<&str> = self.exts().map(Ext::uri).collect();
        (!uris.is_empty()).then(|| uris.join(", "))
    }
}

/// The URIs a request's `A2A-Extensions` field lines name.
///
/// Every line is read — RFC 9110 lets a sender split a list across repeated
/// lines, and a proxy may — each split on `,`, trimmed, empties dropped and
/// duplicates removed in first-seen order. A line that is not UTF-8, and a
/// token over [`MAX_EXTENSION_TOKEN_BYTES`], name nothing; at most
/// [`MAX_EXTENSION_TOKENS`] tokens are considered. None of this is refused:
/// the spec lets an agent ignore what it does not support.
pub fn parse_extension_header<'a>(lines: impl IntoIterator<Item = &'a [u8]>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut considered = 0;
    for line in lines {
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        for token in line.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            if considered == MAX_EXTENSION_TOKENS {
                return out;
            }
            considered += 1;
            if token.len() <= MAX_EXTENSION_TOKEN_BYTES && !out.iter().any(|u| u == token) {
                out.push(token.to_string());
            }
        }
    }
    out
}

/// The listener's extension gate: what `requested` activates on `route`,
/// given what the instance `declared` — or the JSON-RPC `error` object
/// refusing the request.
///
/// * An extension method is `-32601` unless its extension is declared
///   (`EXTENSION_NOT_DECLARED`) and activated (`EXTENSION_NOT_ACTIVATED`):
///   a method is part of the extension, so using it without the header is
///   using the extension without saying so.
/// * A required extension that applies to the method and was not activated
///   is `-32008`.
/// * Everything else is answered, with requested ∩ declared ∩ applies.
pub fn negotiate(
    requested: &[String],
    declared: &[Declaration],
    route: Route,
) -> Result<Active, Value> {
    let is_declared = |e: Ext| declared.iter().any(|d| d.ext == e);
    let is_requested = |e: Ext| requested.iter().any(|u| u == e.uri());
    if let Route::Extension { ext_method } = route
        && let Some(owner) = owner_of(ext_method)
    {
        let uri = owner.uri();
        let refused = if !is_declared(owner) {
            Some((
                reason::EXTENSION_NOT_DECLARED,
                format!("{uri} is not offered by this instance"),
            ))
        } else if !is_requested(owner) {
            Some((
                reason::EXTENSION_NOT_ACTIVATED,
                format!("method not available: activate {uri} with the A2A-Extensions header"),
            ))
        } else {
            None
        };
        if let Some((why, message)) = refused {
            return Err(error_object(
                errors::METHOD_NOT_FOUND,
                &message,
                errors::error_info(
                    errors::domain_of(why),
                    why,
                    &[("extension", uri), ("method", ext_method)],
                ),
            ));
        }
    }
    let missing: Vec<&str> = declared
        .iter()
        .filter(|d| d.required && d.ext.applies_to(route) && !is_requested(d.ext))
        .map(|d| d.ext.uri())
        .collect();
    if !missing.is_empty() {
        let list = missing.join(", ");
        return Err(error_object(
            errors::EXTENSION_SUPPORT_REQUIRED,
            &format!("this agent requires {list}: activate it with the A2A-Extensions header"),
            errors::error_info(
                errors::domain_of(reason::EXTENSION_SUPPORT_REQUIRED),
                reason::EXTENSION_SUPPORT_REQUIRED,
                &[("extensions", &list)],
            ),
        ));
    }
    Ok(declared
        .iter()
        .map(|d| d.ext)
        .filter(|e| is_requested(*e) && e.applies_to(route))
        .fold(Active::NONE, Active::with))
}

/// A JSON-RPC `error` object carrying one detail.
fn error_object(code: i64, message: &str, detail: Value) -> Value {
    json!({"code": code, "message": message, "data": [detail]})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::surface::route_of;

    fn route(method: &str) -> Route {
        route_of(method).unwrap_or_else(|| panic!("{method} does not route"))
    }

    fn uris(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    fn reason_of(e: &Value) -> (&str, &str) {
        (
            e["data"][0]["reason"].as_str().unwrap_or_default(),
            e["data"][0]["domain"].as_str().unwrap_or_default(),
        )
    }

    /// Activated is exactly requested ∩ declared ∩ applies-to-the-method,
    /// for every method the table routes, every subset of the registry a
    /// request may name and both instances (feed on, feed off) — and an
    /// unknown URI, which activates nothing.
    #[test]
    fn negotiation_intersects_requested_declared_and_applicable() {
        let methods: Vec<&str> = SpecMethod::ALL
            .iter()
            .map(|m| m.name())
            .chain(extension_methods().iter().map(|(m, ..)| *m))
            .collect();
        for events in [false, true] {
            let declared = declared_when(events);
            for mask in 0u8..(1 << Ext::ALL.len()) {
                let mut requested: Vec<String> = Ext::ALL
                    .iter()
                    .filter(|e| mask & e.bit() != 0)
                    .map(|e| e.uri().to_string())
                    .collect();
                requested.push("https://example.invalid/nope/v1".into());
                for method in &methods {
                    let r = route(method);
                    let Ok(active) = negotiate(&requested, &declared, r) else {
                        // Only an extension method is ever refused here.
                        assert!(matches!(r, Route::Extension { .. }), "{method}");
                        continue;
                    };
                    for e in Ext::ALL {
                        let want = mask & e.bit() != 0
                            && declared.iter().any(|d| d.ext == *e)
                            && e.applies_to(r);
                        assert_eq!(
                            active.contains(*e),
                            want,
                            "events={events} mask={mask:03b} {method}: {e:?}"
                        );
                    }
                }
            }
        }
        // The rows that matter by name.
        let all = uris(&[
            COMMAND_EXTENSION,
            EVENTS_EXTENSION,
            TASK_ANNOTATIONS_EXTENSION,
        ]);
        let on = declared_when(true);
        let off = declared_when(false);
        let get = negotiate(&all, &on, route("GetTask")).unwrap();
        assert_eq!(get.echo().as_deref(), Some(TASK_ANNOTATIONS_EXTENSION));
        let send = negotiate(&all, &on, route("SendMessage")).unwrap();
        assert_eq!(
            send.echo().unwrap(),
            format!("{COMMAND_EXTENSION}, {TASK_ANNOTATIONS_EXTENSION}")
        );
        let feed = negotiate(&all, &on, route(EVENTS_METHOD)).unwrap();
        assert_eq!(
            feed.echo().unwrap(),
            format!("{EVENTS_EXTENSION}, {TASK_ANNOTATIONS_EXTENSION}")
        );
        let card = negotiate(&all, &on, route("GetExtendedAgentCard")).unwrap();
        assert_eq!(card, Active::NONE, "nothing applies to the card");
        assert_eq!(card.echo(), None, "and nothing is echoed");
        // A peer that activates the command extension alone never reaches
        // an operator method: it is refused before any authorization runs.
        let command_only = uris(&[COMMAND_EXTENSION, TASK_ANNOTATIONS_EXTENSION]);
        let operator_methods: Vec<&str> = extension_methods()
            .iter()
            .filter(|(_, e, _)| *e == Ext::Operator)
            .map(|(m, ..)| *m)
            .collect();
        assert!(operator_methods.contains(&"agentd.operator/admin.drain"));
        for m in &operator_methods {
            let e = negotiate(&command_only, &on, route(m)).unwrap_err();
            assert_eq!(e["code"], errors::METHOD_NOT_FOUND, "{m}");
        }
        // Activated, a method that does work echoes task-annotations with
        // the operator extension — its answer is a Task — and a read does
        // not: its answer is a document.
        let operator = uris(&[OPERATOR_EXTENSION, TASK_ANNOTATIONS_EXTENSION]);
        let drain = negotiate(&operator, &on, route("agentd.operator/admin.drain")).unwrap();
        assert_eq!(
            drain.echo().unwrap(),
            format!("{OPERATOR_EXTENSION}, {TASK_ANNOTATIONS_EXTENSION}")
        );
        let status = negotiate(&operator, &on, route("agentd.operator/status")).unwrap();
        assert_eq!(status.echo().as_deref(), Some(OPERATOR_EXTENSION));
        // And the operator extension applies to no core method: a send
        // that names it does not activate it.
        let send = negotiate(&operator, &on, route("SendMessage")).unwrap();
        assert!(!send.contains(Ext::Operator));
        // Declared matters: the feed's URI on a feed-off instance activates
        // nothing on a method it would otherwise apply to.
        let only_events = uris(&[EVENTS_EXTENSION]);
        assert!(
            negotiate(&only_events, &on, route(EVENTS_METHOD))
                .unwrap()
                .contains(Ext::Events)
        );
        assert!(negotiate(&only_events, &off, route(EVENTS_METHOD)).is_err());
    }

    /// Every line is read, split, trimmed, deduplicated in order; empties,
    /// non-UTF-8 lines and oversized tokens name nothing; and no more than
    /// the cap is considered, however the tokens are spread over lines.
    #[test]
    fn header_parsing_merges_lines_trims_dedupes_and_caps() {
        let parse = |lines: &[&[u8]]| parse_extension_header(lines.iter().copied());
        assert_eq!(
            parse(&[b" urn:a ,urn:b,, urn:a", b"urn:c", b"", b" , ", b"urn:b"]),
            uris(&["urn:a", "urn:b", "urn:c"])
        );
        assert_eq!(parse(&[b"\xff\xfe urn:bad", b"urn:ok"]), uris(&["urn:ok"]));
        let long = format!("urn:{}", "x".repeat(MAX_EXTENSION_TOKEN_BYTES));
        let edge = format!("urn:{}", "y".repeat(MAX_EXTENSION_TOKEN_BYTES - 4));
        let line = format!("{long}, {edge}");
        assert_eq!(parse(&[line.as_bytes()]), vec![edge.clone()]);
        // The cap counts tokens considered, across lines: the 33rd is never
        // looked at, even when it is one agentd declares.
        let many: Vec<String> = (0..MAX_EXTENSION_TOKENS)
            .map(|i| format!("urn:{i}"))
            .collect();
        let first = many[..10].join(",");
        let rest = format!("{}, {COMMAND_EXTENSION}", many[10..].join(","));
        let got = parse(&[first.as_bytes(), rest.as_bytes()]);
        assert_eq!(got, many, "the cap");
        // Duplicates count toward it: a header cannot buy lookups by
        // repeating itself.
        let repeated = vec!["urn:a"; MAX_EXTENSION_TOKENS].join(",");
        let line = format!("{repeated},urn:b");
        assert_eq!(parse(&[line.as_bytes()]), uris(&["urn:a"]));
        // Matching is exact: case and a trailing slash are other URIs.
        let odd = format!("{}, {COMMAND_EXTENSION}/", COMMAND_EXTENSION.to_uppercase());
        let got = parse(&[odd.as_bytes()]);
        let active = negotiate(&got, &declared_when(true), route("SendMessage")).unwrap();
        assert_eq!(active, Active::NONE, "{got:?}");
    }

    /// A required extension the request did not activate is `-32008` with
    /// the spec's reason, on the methods it applies to — and only those.
    /// None of agentd's is required, so the declaration is synthetic.
    #[test]
    fn a_required_extension_not_activated_is_refused() {
        let declared = vec![
            Declaration {
                ext: Ext::Command,
                required: false,
            },
            Declaration {
                ext: Ext::TaskAnnotations,
                required: true,
            },
        ];
        let e = negotiate(&[], &declared, route("GetTask")).unwrap_err();
        assert_eq!(e["code"], errors::EXTENSION_SUPPORT_REQUIRED, "{e}");
        assert_eq!(
            reason_of(&e),
            (reason::EXTENSION_SUPPORT_REQUIRED, errors::A2A_DOMAIN),
            "{e}"
        );
        assert_eq!(
            e["data"][0]["metadata"]["extensions"], TASK_ANNOTATIONS_EXTENSION,
            "{e}"
        );
        // Activated, it is answered.
        let active = negotiate(
            &uris(&[TASK_ANNOTATIONS_EXTENSION]),
            &declared,
            route("GetTask"),
        )
        .unwrap();
        assert!(active.contains(Ext::TaskAnnotations));
        // It does not apply to the card, so the card is not held to it.
        assert!(negotiate(&[], &declared, route("GetExtendedAgentCard")).is_ok());
        // agentd's own declarations require nothing.
        for events in [false, true] {
            for d in declared_when(events) {
                assert!(!d.required, "{d:?}");
            }
            for m in SpecMethod::ALL {
                assert!(negotiate(&[], &declared_when(events), Route::Spec(*m)).is_ok());
            }
        }
    }

    /// An extension method is `-32601` unless its extension is declared and
    /// the request activates it, with a reason saying which — and the
    /// declared check comes first, so a feed-off instance says so whatever
    /// the request named.
    #[test]
    fn an_extension_method_needs_its_extension() {
        for (method, owner, _) in extension_methods() {
            let r = route(method);
            let uri = owner.uri();
            let on = declared_when(true);
            // An instance that does not declare this method's extension —
            // which only the feed's can be — stood in for by leaving it out.
            let off: Vec<Declaration> = on.iter().filter(|d| d.ext != *owner).copied().collect();
            let asked = uris(&[uri]);
            for (declared, requested, want) in [
                (&on, &[][..], reason::EXTENSION_NOT_ACTIVATED),
                (&off, &[][..], reason::EXTENSION_NOT_DECLARED),
                (&off, &asked[..], reason::EXTENSION_NOT_DECLARED),
            ] {
                let e = negotiate(requested, declared, r).unwrap_err();
                assert_eq!(e["code"], errors::METHOD_NOT_FOUND, "{e}");
                assert_eq!(reason_of(&e), (want, errors::AGENTD_DOMAIN), "{e}");
                assert_eq!(e["data"][0]["metadata"]["extension"], uri, "{e}");
                assert_eq!(e["data"][0]["metadata"]["method"], *method, "{e}");
            }
            let e = negotiate(&[], &on, r).unwrap_err();
            assert_eq!(
                e["message"],
                format!("method not available: activate {uri} with the A2A-Extensions header")
            );
            let e = negotiate(&[], &off, r).unwrap_err();
            assert_eq!(
                e["message"],
                format!("{uri} is not offered by this instance")
            );
            let active = negotiate(&asked, &on, r).unwrap();
            assert!(active.contains(*owner), "{method}");
            assert!(owner.applies_to(r), "{method} is its extension's");
        }
    }

    /// Every URI in the registry is agentd's (`https://agentd.dev/a2a/…`),
    /// carries no version segment, and is its own: an incompatible change
    /// takes a new name, so a `/v<N>` here would be the old habit coming
    /// back. Each extension method is namespaced under its extension's
    /// name, read off the URI's last segment.
    #[test]
    fn every_extension_uri_is_agentds_unversioned_and_unique() {
        let mut seen = Vec::new();
        for uri in Ext::PUBLISHED
            .iter()
            .map(|e| e.uri())
            .chain(std::iter::once(UNIX_BINDING))
        {
            assert!(uri.starts_with("https://agentd.dev/a2a/"), "{uri}");
            for seg in uri.split('/') {
                assert!(
                    !seg.strip_prefix('v')
                        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())),
                    "{uri} carries a version segment {seg:?}"
                );
            }
            assert!(!seen.contains(&uri), "{uri} twice");
            seen.push(uri);
        }
        for (method, owner, _) in extension_methods() {
            let (ns, _) = method.split_once('/').expect("a namespaced method");
            let name = owner.uri().rsplit('/').next().unwrap();
            assert_eq!(ns, format!("agentd.{name}"), "{method}");
        }
    }

    // ── The published contract: registry, spec pages, schema bundles ──────

    /// The workspace root, where `docs/` and `apps/site/` live.
    fn repo() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn read_repo(rel: &str) -> String {
        std::fs::read_to_string(repo().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
    }

    /// The rows of the first table under the heading line `heading` in `doc`,
    /// header and separator dropped, each cell trimmed. A spec states its
    /// vocabulary in these tables, and the tests below hold them to the code.
    fn table_under(doc: &str, heading: &str) -> Vec<Vec<String>> {
        let mut lines = doc.lines().skip_while(|l| l.trim() != heading);
        assert!(lines.next().is_some(), "no {heading:?} section");
        let rows: Vec<Vec<String>> = lines
            .skip_while(|l| !l.starts_with('|'))
            .take_while(|l| l.starts_with('|'))
            .map(|l| {
                l.trim()
                    .trim_matches('|')
                    .split('|')
                    .map(|c| c.trim().to_string())
                    .collect()
            })
            .collect();
        assert!(rows.len() > 2, "{heading:?} has no table rows");
        rows[2..].to_vec()
    }

    /// A cell naming one identifier: `` `name` `` → `name`.
    fn ident(cell: &str) -> &str {
        cell.trim_matches('`')
    }

    /// Every URI agentd publishes — each extension and the unix binding —
    /// has exactly one registry entry, its path read off the URI, a spec file
    /// that names the URI and says it carries no version, and a schema bundle
    /// served beside it whose `$id` is that address (the binding: none). No
    /// spec file under `docs/ext/` belongs to nothing.
    #[test]
    fn every_extension_uri_has_its_spec_and_registry_entry() {
        let registry = registry();
        let entries = registry.as_array().unwrap();
        let uris: Vec<&str> = Ext::PUBLISHED
            .iter()
            .map(|e| e.uri())
            .chain(BINDINGS.iter().copied())
            .collect();
        assert_eq!(
            entries
                .iter()
                .map(|e| e["uri"].as_str().unwrap())
                .collect::<Vec<_>>(),
            uris,
            "one entry per URI, in registry order"
        );
        for (entry, uri) in entries.iter().zip(&uris) {
            let binding = BINDINGS.contains(uri);
            let path = entry["path"].as_str().unwrap();
            assert_eq!(format!("{URI_BASE}{path}"), *uri, "{entry}");
            assert!(
                path.starts_with(if binding { "a2a/binding/" } else { "a2a/ext/" }),
                "{entry}"
            );
            assert_eq!(entry["kind"], if binding { "binding" } else { "extension" });
            assert_eq!(entry["required"], false, "{entry}");
            let spec = entry["spec"].as_str().unwrap();
            let text = read_repo(spec);
            assert!(
                text.contains(&format!("`{uri}`")),
                "{spec} never names {uri}"
            );
            assert!(
                text.contains("carries no version"),
                "{spec} does not say that its URI carries no version"
            );
            let name = name_of(uri);
            match bundle_of(name) {
                Some(bundle) => {
                    assert!(!binding, "{uri}");
                    assert_eq!(entry["schema"], schema_of(uri), "{entry}");
                    assert_eq!(bundle["$id"], entry["schema"], "{name}");
                    assert_eq!(
                        bundle["$schema"],
                        "https://json-schema.org/draft/2020-12/schema"
                    );
                }
                None => {
                    assert!(binding, "{uri} has no bundle");
                    assert!(entry["schema"].is_null(), "{entry}");
                }
            }
        }
        let specs: Vec<&str> = entries
            .iter()
            .map(|e| e["spec"].as_str().unwrap())
            .collect();
        for f in std::fs::read_dir(repo().join("docs/ext")).unwrap() {
            let f = f.unwrap().file_name().into_string().unwrap();
            let rel = format!("docs/ext/{f}");
            assert!(
                specs.contains(&rel.as_str()),
                "{rel} specifies no URI agentd publishes"
            );
        }
    }

    /// The label a spec's op table gives each [`Floor`], [`Gate`] and reply.
    fn floor_label(spec: &super::super::ops::OpSpec) -> String {
        use super::super::ops::Floor;
        match spec.floor {
            Floor::Operator => "operator".into(),
            Floor::AnyNamed => "any named caller".into(),
            Floor::Granted if spec.defaults.is_empty() => "a grant".into(),
            Floor::Granted => {
                let roles: Vec<String> = spec
                    .defaults
                    .iter()
                    .map(|r| format!("`{}`", serde_json::to_value(r).unwrap().as_str().unwrap()))
                    .collect();
                format!("{} or a grant", roles.join(", "))
            }
        }
    }

    fn gate_label(spec: &super::super::ops::OpSpec) -> &'static str {
        use super::super::ops::{Gate, Handler};
        if spec.handler == Handler::Reserved {
            return "never";
        }
        match spec.gate {
            Gate::Always => "always",
            Gate::Introspection => "`a2a.introspection.enabled`",
            Gate::DeviceGrant => "`a2a.device_grant.enabled`",
            Gate::Listener => "a TCP listener",
            Gate::Companies => "a `companies` entry",
            Gate::Allowances => "an allowance (`security.payments.allowances`)",
            Gate::Delegation => "an identity provider or a `grant: id_jag` server",
        }
    }

    /// The keys `card.rs` sets under each extension's `params` when it
    /// narrows a declaration to its caller, read from the source: each
    /// `ext["params"]["<key>"]` belongs to the `uri == <CONST>` branch it
    /// sits in. The declarations' own keys are read from the values.
    fn narrowed_keys() -> Vec<(&'static str, String)> {
        let src = read_repo("apps/agentd/src/runtime/a2a_server/card.rs");
        let body = src
            .split_once("\nfn narrow(")
            .map(|(_, rest)| rest.split("\n}\n").next().unwrap_or_default())
            .expect("card.rs has fn narrow");
        let consts = [
            ("COMMAND_EXTENSION", COMMAND_EXTENSION),
            ("OPERATOR_EXTENSION", OPERATOR_EXTENSION),
            ("EVENTS_EXTENSION", EVENTS_EXTENSION),
            ("TASK_ANNOTATIONS_EXTENSION", TASK_ANNOTATIONS_EXTENSION),
        ];
        let mut out = Vec::new();
        let mut owner: Option<&'static str> = None;
        for line in body.lines() {
            if let Some((_, uri)) = consts
                .iter()
                .find(|(c, _)| line.contains(&format!("uri == {c}")))
            {
                owner = Some(uri);
            }
            let mut rest = line;
            while let Some(i) = rest.find("[\"params\"][\"") {
                rest = &rest[i + "[\"params\"][\"".len()..];
                let key = rest.split('"').next().unwrap_or_default();
                let uri = owner
                    .unwrap_or_else(|| panic!("card.rs sets params.{key} outside a uri branch"));
                out.push((uri, key.to_string()));
            }
        }
        assert!(
            !out.is_empty(),
            "the scan found no narrowed params in card.rs"
        );
        out
    }

    /// Each spec states the vocabulary it publishes, and the code is the
    /// authority on it:
    ///
    /// * the command spec's op table is the command rows of [`OPS`] — every
    ///   listed op, then the reserved `_instance.*` members and the names
    ///   served by nothing — and the operator spec's method table is its
    ///   operator rows, each method by its name; each with its reply, who may
    ///   call it, when it is served and its description, in table order;
    /// * the events spec's kinds table is [`FeedKind::ALL`], each with its
    ///   audience;
    /// * each spec's params table is exactly the keys its declaration
    ///   carries on the public card and the keys `card.rs` adds on the
    ///   extended one, each marked with the card it is on.
    #[test]
    fn extension_specs_document_the_whole_vocabulary() {
        use super::super::events::{Audience, FeedKind};
        use super::super::ops::{INSTANCE_OPS, OPS, OpExt, Reply};

        let command = read_repo(&spec_doc(COMMAND_EXTENSION));
        let rows = table_under(&command, "## Ops");
        let mut want: Vec<[String; 5]> = Vec::new();
        let mut want_methods: Vec<[String; 5]> = Vec::new();
        for spec in OPS {
            let reply = match spec.reply {
                Reply::Message => "message",
                Reply::Task => "task",
            };
            let row = |name: &str, description: &str| {
                [
                    name.to_string(),
                    reply.to_string(),
                    floor_label(spec),
                    gate_label(spec).to_string(),
                    description.to_string(),
                ]
            };
            if spec.ext == OpExt::Operator {
                want_methods.push(row(&operator_method(spec.name), spec.description));
            } else if spec.name.ends_with('.') {
                for m in INSTANCE_OPS
                    .iter()
                    .filter(|m| m.name.starts_with(spec.name))
                {
                    want.push(row(m.name, m.description));
                }
            } else {
                want.push(row(spec.name, spec.description));
            }
        }
        let cells = |rows: &[Vec<String>]| -> Vec<[String; 5]> {
            rows.iter()
                .map(|r| {
                    assert_eq!(r.len(), 5, "an op row has five cells: {r:?}");
                    [
                        ident(&r[0]).to_string(),
                        r[1].clone(),
                        r[2].clone(),
                        r[3].clone(),
                        r[4].clone(),
                    ]
                })
                .collect()
        };
        assert_eq!(
            cells(&rows),
            want,
            "docs/ext/command.md's op table is not the command rows of OPS"
        );
        let operator = read_repo(&spec_doc(OPERATOR_EXTENSION));
        assert_eq!(
            cells(&table_under(&operator, "## Methods")),
            want_methods,
            "docs/ext/operator.md's method table is not the operator rows of OPS"
        );

        let events = read_repo(&spec_doc(EVENTS_EXTENSION));
        let got: Vec<(String, String)> = table_under(&events, "## Kinds")
            .iter()
            .map(|r| (ident(&r[0]).to_string(), r[1].clone()))
            .collect();
        let want: Vec<(String, String)> = FeedKind::ALL
            .iter()
            .map(|k| {
                let who = match k.audience() {
                    Audience::All => "every subscriber",
                    Audience::Owner => "its owner and operators",
                    Audience::Operator => "operators",
                };
                // `kinds_for` holds audit back while introspection is off.
                let who = if *k == FeedKind::Audit {
                    format!("{who}, while `a2a.introspection.enabled`")
                } else {
                    who.to_string()
                };
                (k.as_str().to_string(), who)
            })
            .collect();
        assert_eq!(
            got, want,
            "docs/ext/events.md's kinds table is not FeedKind::ALL"
        );

        let narrowed = narrowed_keys();
        for ext in Ext::PUBLISHED {
            let public = ext.declaration()["params"].clone();
            let mut want: Vec<(String, &str)> = public
                .as_object()
                .unwrap()
                .keys()
                .map(|k| (k.clone(), "public"))
                .collect();
            for (uri, key) in &narrowed {
                if *uri == ext.uri() && !want.iter().any(|(k, _)| k == key) {
                    want.push((key.clone(), "extended"));
                }
            }
            want.sort();
            let doc = read_repo(&spec_doc(ext.uri()));
            let mut got: Vec<(String, &str)> = table_under(&doc, "## Params")
                .iter()
                .map(|r| {
                    let card = match r[2].as_str() {
                        "public" => "public",
                        "extended" => "extended",
                        other => panic!("{:?}: the card column says {other:?}", ext.name()),
                    };
                    (ident(&r[0]).to_string(), card)
                })
                .collect();
            got.sort();
            assert_eq!(
                got,
                want,
                "the params table of {} is not the card's",
                ext.name()
            );
        }
    }

    /// The `i64` error codes `a2a/errors.rs` names, by identifier, the
    /// JSON-RPC ones it re-exports from the MCP crate resolved there.
    fn error_codes() -> std::collections::BTreeMap<String, i64> {
        fn consts(src: &str) -> Vec<(String, String)> {
            src.lines()
                .filter_map(|l| l.trim().strip_prefix("pub const "))
                .filter_map(|l| l.split_once(": i64 = "))
                .map(|(n, v)| (n.to_string(), v.trim_end_matches(';').to_string()))
                .collect()
        }
        let rpc: std::collections::BTreeMap<String, String> =
            consts(&read_repo("apps/agentd/src/mcp/rpc/mod.rs"))
                .into_iter()
                .collect();
        consts(&read_repo("apps/agentd/src/a2a/errors.rs"))
            .into_iter()
            .map(|(name, v)| {
                let v = match v.strip_prefix("crate::mcp::rpc::") {
                    Some(r) => rpc[r].clone(),
                    None => v,
                };
                let code = v.parse().unwrap_or_else(|_| panic!("{name} = {v}"));
                (name, code)
            })
            .collect()
    }

    /// Every `reason::R` a source emits outside its tests, with the code of
    /// the refusal it sits in: the last error-code identifier named on the
    /// lines before it (a code and a reason share some names, so a name
    /// under `reason::` is never taken for a code).
    fn emitted_reasons(
        rel: &str,
        codes: &std::collections::BTreeMap<String, i64>,
    ) -> Vec<(String, i64)> {
        let src = read_repo(rel);
        let src = src.split("\n#[cfg(test)]").next().unwrap_or_default();
        let lines: Vec<&str> = src.lines().collect();
        let code_on = |line: &str| -> Option<i64> {
            line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
                .filter(|t| !t.starts_with("reason::"))
                .filter_map(|t| codes.get(t.trim_start_matches("errors::")))
                .next_back()
                .copied()
        };
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let mut rest = *line;
            while let Some(at) = rest.find("reason::") {
                rest = &rest[at + "reason::".len()..];
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_uppercase() || *c == '_')
                    .collect();
                let code = (i.saturating_sub(8)..=i)
                    .rev()
                    .find_map(|j| code_on(lines[j]))
                    .unwrap_or_else(|| panic!("{rel}:{}: reason::{name} has no code", i + 1));
                out.push((name, code));
            }
        }
        out
    }

    /// The two op specs' error tables are what the op paths refuse with:
    /// each row names a reason `errors::reason` defines, with the code every
    /// site that emits it answers, and every agentd reason the command path
    /// or an operator method emits has its row in one of the two. A renamed
    /// reason or a changed code would otherwise publish a normative contract
    /// the listener does not keep.
    #[test]
    fn the_op_specs_error_tables_are_what_the_op_paths_refuse_with() {
        let codes = error_codes();
        let errors_src = read_repo("apps/agentd/src/a2a/errors.rs");
        let reasons: Vec<&str> = errors_src
            .split_once("pub mod reason {")
            .map(|(_, rest)| rest.split('}').next().unwrap_or_default())
            .expect("errors.rs has mod reason")
            .lines()
            .filter_map(|l| l.trim().strip_prefix("pub const "))
            .filter_map(|l| l.split(':').next())
            .collect();

        let mut emitted: Vec<(String, i64)> = Vec::new();
        for rel in [
            "apps/agentd/src/runtime/surface/ops.rs",
            "apps/agentd/src/runtime/a2a_server/commands.rs",
            "apps/agentd/src/runtime/a2a_server/admin.rs",
            "apps/agentd/src/runtime/a2a_server/auth_ops.rs",
        ] {
            emitted.extend(emitted_reasons(rel, &codes));
        }
        assert!(!emitted.is_empty(), "the scan found no refusal");

        let mut documented = Vec::new();
        for uri in [COMMAND_EXTENSION, OPERATOR_EXTENSION] {
            let doc = spec_doc(uri);
            for r in &table_under(&read_repo(&doc), "## Errors") {
                assert_eq!(r.len(), 3, "an error row has three cells: {r:?}");
                let code: i64 = ident(&r[0])
                    .parse()
                    .unwrap_or_else(|_| panic!("the code cell {:?} is not a number", r[0]));
                let reason = ident(&r[1]).to_string();
                assert!(
                    reasons.contains(&reason.as_str()),
                    "{doc} names {reason}, which errors::reason does not define"
                );
                for (_, got) in emitted.iter().filter(|(e, _)| *e == reason) {
                    assert_eq!(
                        *got, code,
                        "{doc} gives {reason} the code {code}; the op paths answer {got}"
                    );
                }
                documented.push(reason);
            }
        }
        for (reason, code) in &emitted {
            assert!(
                documented.contains(reason),
                "the op paths refuse with {reason} ({code}), which neither docs/ext/command.md nor docs/ext/operator.md lists"
            );
        }
    }

    /// The task-annotations bundle accepts what the wire writes on a task
    /// that has every optional fact, and one that has none — and is closed,
    /// so a fact the wire adds without the schema is caught here.
    #[cfg(feature = "a2a")]
    #[test]
    fn task_annotations_bundle_accepts_what_the_wire_writes() {
        use crate::a2a::tasks::{Link, State, Task};
        let bundle = task_annotations_bundle();
        let mut full = Task::new(
            "t-1",
            "ctx-1",
            Some("user:alice"),
            Link::Run { id: "r-1".into() },
        );
        full.ask_schema = Some(json!({"type": "object"}));
        full.ask_channel = Some("@channel/ops".into());
        full.security_gate = true;
        full.command = Some("workflow.run".into());
        // Every optional member the wire writes is set here, so a member the
        // closed schema does not publish fails this test.
        full.consent_gate = Some(json!({"gate": "g-1", "kind": "device", "server": "s",
            "verification_uri": "https://idp.example/device", "user_code": "ABCD", "expires_at": 1}));
        full.sign_in_link =
            Some(json!({"idp": "corp", "start_uri": "https://a.example/s", "expires_at": 1}));
        full.mcp_sign_in = Some(crate::a2a::tasks::McpSignInGate {
            server: "tracker".into(),
            standalone: false,
            method: "device".into(),
            url: "https://idp.example/device".into(),
            code: Some("WXYZ".into()),
        });
        full.trace = Some(crate::obs::trace::TraceContext::mint());
        full.transition(State::Working, None);
        full.transition(State::InputRequired, Some("which one?".into()));
        let bare = Task::new(
            "t-2",
            "ctx-2",
            None,
            Link::Subagent {
                handle: "sa-1".into(),
            },
        );
        let mut browser = full.clone();
        browser.mcp_sign_in = Some(crate::a2a::tasks::McpSignInGate {
            server: "tracker".into(),
            standalone: true,
            method: "browser".into(),
            url: "https://a.example/start".into(),
            code: None,
        });
        for t in [&full, &browser, &bare] {
            let a = crate::a2a::wire::annotations(t);
            let r = crate::jsonschema::validate(&bundle, &a);
            assert!(r.is_ok(), "{a}: {r:?}");
        }
        let mut extra = crate::a2a::wire::annotations(&full);
        extra["unpublished"] = json!(1);
        assert!(crate::jsonschema::validate(&bundle, &extra).is_err());
    }
}
