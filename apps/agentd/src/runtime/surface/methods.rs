// SPDX-License-Identifier: AGPL-3.0-only
//! The JSON-RPC methods the listener answers: the specification's eleven, and
//! the extension methods [`super::extension_methods`] declares.
//!
//! Lives here rather than beside the dispatch because the `--capabilities`
//! manifest is always compiled and the listener is `a2a`-gated: a manifest that
//! could not read the table grew a hand-typed copy of it, and that copy drifted
//! by five methods.
//!
//! [`route_of`] is the whole vocabulary. It matches names exactly — no prefix
//! strip, no 0.3 alias, no convenience method — so a name that is not in the
//! table is `-32601` for every caller, before any authorization runs and
//! before anything reaches the runtime, and every method that is answered went
//! through the version gate a spec client is held to.

use super::extension_methods;

/// The A2A protocol version, as the `A2A-Version` header and a card
/// interface's `protocolVersion` spell it.
pub const A2A_PROTOCOL_VERSION: &str = "1.0";

/// The core A2A 1.0 JSON-RPC methods, and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecMethod {
    SendMessage,
    SendStreamingMessage,
    GetTask,
    ListTasks,
    CancelTask,
    SubscribeToTask,
    CreateTaskPushNotificationConfig,
    GetTaskPushNotificationConfig,
    ListTaskPushNotificationConfigs,
    DeleteTaskPushNotificationConfig,
    GetExtendedAgentCard,
}

impl SpecMethod {
    /// Every core method, in the order the specification lists them.
    pub const ALL: &[SpecMethod] = &[
        SpecMethod::SendMessage,
        SpecMethod::SendStreamingMessage,
        SpecMethod::GetTask,
        SpecMethod::ListTasks,
        SpecMethod::CancelTask,
        SpecMethod::SubscribeToTask,
        SpecMethod::CreateTaskPushNotificationConfig,
        SpecMethod::GetTaskPushNotificationConfig,
        SpecMethod::ListTaskPushNotificationConfigs,
        SpecMethod::DeleteTaskPushNotificationConfig,
        SpecMethod::GetExtendedAgentCard,
    ];

    /// The method's wire name. One exhaustive match, so a variant cannot be
    /// added without a spelling.
    pub fn name(self) -> &'static str {
        match self {
            SpecMethod::SendMessage => "SendMessage",
            SpecMethod::SendStreamingMessage => "SendStreamingMessage",
            SpecMethod::GetTask => "GetTask",
            SpecMethod::ListTasks => "ListTasks",
            SpecMethod::CancelTask => "CancelTask",
            SpecMethod::SubscribeToTask => "SubscribeToTask",
            SpecMethod::CreateTaskPushNotificationConfig => "CreateTaskPushNotificationConfig",
            SpecMethod::GetTaskPushNotificationConfig => "GetTaskPushNotificationConfig",
            SpecMethod::ListTaskPushNotificationConfigs => "ListTaskPushNotificationConfigs",
            SpecMethod::DeleteTaskPushNotificationConfig => "DeleteTaskPushNotificationConfig",
            SpecMethod::GetExtendedAgentCard => "GetExtendedAgentCard",
        }
    }
}

/// Where a method name leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// One of the specification's methods.
    Spec(SpecMethod),
    /// A method an extension declares. Whether this instance declares — and
    /// the request activates — that extension is decided later in the
    /// pipeline, never here: the table does not depend on the settings.
    Extension { ext_method: &'static str },
}

impl Route {
    /// The wire name the route answers to.
    pub fn name(self) -> &'static str {
        match self {
            Route::Spec(m) => m.name(),
            Route::Extension { ext_method } => ext_method,
        }
    }
}

/// The route for `method`, matched exactly, or `None` — which is `-32601`.
pub fn route_of(method: &str) -> Option<Route> {
    if let Some(m) = SpecMethod::ALL.iter().find(|m| m.name() == method) {
        return Some(Route::Spec(*m));
    }
    extension_methods()
        .iter()
        .find(|(name, ..)| *name == method)
        .map(|(name, ..)| Route::Extension { ext_method: name })
}

/// Whether `method` is answered whole — one JSON body, which a signed
/// answer (RFC 0060 §5) can carry a `Content-Digest` of. The streaming
/// methods (`SendStreamingMessage`, `SubscribeToTask`, the events
/// extension's `SubscribeToEvents`) are not, and neither is a name the
/// table does not hold. One list, so a streaming method added later is a
/// stream here too unless it says otherwise.
pub fn answered_whole(method: &str) -> bool {
    match route_of(method) {
        Some(Route::Spec(m)) => !matches!(
            m,
            SpecMethod::SendStreamingMessage | SpecMethod::SubscribeToTask
        ),
        Some(Route::Extension { ext_method }) => {
            super::owner_of(ext_method) == Some(super::Ext::Operator)
        }
        None => false,
    }
}

/// Whether an `A2A-Version` header value names a version this listener
/// speaks, by the rule the SDK's router holds every core method to
/// (a2a-server-lf's `check_a2a_version`, A2A §3.6.2): the major version is
/// [`A2A_PROTOCOL_VERSION`]'s, and a minor or patch is not read. Only
/// agentd's own extension method, which the SDK does not serve, asks this; a
/// missing header is the caller's to read as 0.3.
pub fn accepts_version(header: &str) -> bool {
    let major = |v: &str| v.trim().split('.').next()?.parse::<u32>().ok();
    major(header).is_some_and(|m| Some(m) == major(A2A_PROTOCOL_VERSION))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unary_methods_are_answered_whole() {
        assert!(answered_whole("SendMessage"));
        assert!(answered_whole("GetTask"));
        assert!(answered_whole("agentd.operator/status"));
        assert!(!answered_whole("SendStreamingMessage"));
        assert!(!answered_whole("SubscribeToTask"));
        assert!(!answered_whole(super::super::EVENTS_METHOD));
        assert!(!answered_whole("NoSuchMethod"));
    }

    /// The core table is the SDK's, name for name, in both directions — so a
    /// method the SDK defines cannot be missing from the table, and a method
    /// we invented or misspelled cannot pose as a core one. The SDK's
    /// constants are listed by name rather than iterated, because the crate
    /// offers no list to iterate: a twelfth constant must be added here on
    /// purpose.
    #[cfg(feature = "a2a")]
    #[test]
    fn spec_methods_are_exactly_the_sdks() {
        use a2a_types::methods as m;
        let sdk = [
            m::SEND_MESSAGE,
            m::SEND_STREAMING_MESSAGE,
            m::GET_TASK,
            m::LIST_TASKS,
            m::CANCEL_TASK,
            m::SUBSCRIBE_TO_TASK,
            m::CREATE_PUSH_CONFIG,
            m::GET_PUSH_CONFIG,
            m::LIST_PUSH_CONFIGS,
            m::DELETE_PUSH_CONFIG,
            m::GET_EXTENDED_AGENT_CARD,
        ];
        let ours: Vec<&str> = SpecMethod::ALL.iter().map(|m| m.name()).collect();
        for name in &ours {
            assert!(sdk.contains(name), "{name:?} is not an A2A method: {sdk:?}");
        }
        for name in sdk {
            assert!(
                ours.contains(&name),
                "the SDK defines {name:?} and the table does not route it"
            );
        }
        assert_eq!(ours.len(), sdk.len(), "no method is listed twice");
    }

    /// Every name the table routes, and nothing else: the specification's,
    /// then the declared extension methods, each to its own route. Anything
    /// else — an earlier specification's names included — is refused, which
    /// is what makes it `-32601` on the wire.
    #[test]
    fn route_table_is_exact() {
        for m in SpecMethod::ALL {
            assert_eq!(route_of(m.name()), Some(Route::Spec(*m)), "{m:?}");
            assert_eq!(Route::Spec(*m).name(), m.name());
        }
        for (name, uri, _) in extension_methods() {
            assert_eq!(
                route_of(name),
                Some(Route::Extension { ext_method: name }),
                "{name}"
            );
            // A declaration must name an extension of the registry, or a
            // client asking for it by URI could never be granted it.
            assert!(
                super::super::Ext::ALL.contains(uri),
                "{name:?} is declared under {uri:?}, which is not in the registry"
            );
            assert!(
                route_of(name).is_some_and(|r| !matches!(r, Route::Spec(_))),
                "an extension method is never a core one: {name}"
            );
        }
        for other in [
            // A2A 0.3's names (spec §3.6.2): a 1.0 server does not answer them.
            "agent/getAuthenticatedExtendedCard",
            "message/send",
            "message/stream",
            "tasks/get",
            "tasks/cancel",
            "tasks/resubscribe",
            "tasks/pushNotificationConfig/set",
            "SetTaskPushNotificationConfig",
            // The bridge's own verbs are not wire methods.
            "PublicCard",
            "NewTaskId",
            "PushConfigSet",
            // Case and whitespace are not forgiven.
            "sendmessage",
            " SendMessage",
            "SendMessage ",
            "",
        ] {
            assert_eq!(route_of(other), None, "{other:?} must not route");
        }
    }

    #[test]
    fn the_version_gate_reads_the_major_as_the_sdk_does() {
        for ok in ["1.0", " 1.0 ", "1.0.0", "1.0.7", "1.0.x", "1", "1.", "1.1"] {
            assert!(accepts_version(ok), "{ok:?}");
        }
        for no in ["", " ", "0.3", "0.3.0", "2.0", "v1.0", "one", ".0"] {
            assert!(!accepts_version(no), "{no:?}");
        }
    }
}
