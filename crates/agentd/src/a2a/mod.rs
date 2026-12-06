// SPDX-License-Identifier: AGPL-3.0-only
//! The **A2A surface**: agentd's only external channel.
//! Principals + roles + authorization ([`principals`]) and durable tasks +
//! conversations ([`tasks`]). The transport binding — the HTTPS listener and
//! the command/NL/gate routing into the runtime — lives in the runtime, so
//! this module stays a pure model of who may call what and what a task is.

/// The AG-UI 1.0 wire (RFC 0059 §4): the run input, the events, the
/// stream-order check.
#[cfg(feature = "a2a")]
pub mod agui;
/// An instance child's own channel to its parent, handed over at spawn.
/// Always compiled, so the instance tier makes one with or without a
/// listener of its own.
pub mod channel;
/// The A2A error vocabulary. Always compiled, so code outside the `a2a`
/// feature can name a code without a copy of it.
pub mod errors;
/// Inbound access tokens: the listener as an OAuth resource server (RFC
/// 0044 §5.9).
#[cfg(all(feature = "a2a", feature = "oauth"))]
pub mod inbound;
/// Signing in at the IdP on the listener origin (RFC 0044 §5.4).
#[cfg(feature = "a2a")]
pub mod login;
/// The authorization server the listener hosts.
#[cfg(feature = "a2a")]
pub mod oauth;
/// Talking to another agent: the outbound half, in the spec's types.
#[cfg(feature = "a2a")]
pub mod peer;
/// agentd's answers to the A2A specification's server ports.
#[cfg(feature = "a2a")]
pub mod ports;
pub mod principals;
/// Push notifications: telling a caller instead of making it watch.
#[cfg(feature = "a2a")]
pub mod push;
/// The listener: identity in, protocol out.
#[cfg(feature = "a2a")]
pub mod sdk_gaps;

#[cfg(feature = "a2a")]
pub mod serve;
/// Where a unix-socket listener binds. Always compiled, so the instance tier
/// can choose a socket its child's listener will bind.
pub mod socket;
/// A2A Structured Input: a gate's answer schema and its answer as tagged
/// DataParts (RFC 0059 §3).
#[cfg(feature = "a2a")]
pub mod structured_input;
pub mod tasks;
/// The wire projection, built from the specification's own types.
#[cfg(feature = "a2a")]
pub mod wire;
/// Where x402 rides on A2A: the a2a-x402 extension's metadata (RFC 0049).
#[cfg(feature = "a2a")]
pub mod x402;

pub use principals::{Evidence, Principal, Resolution, Resolver, Via};

/// The prefix of an inbound access token's session handle (RFC 0044 §5.9),
/// named whatever the build so a sid is read alike everywhere.
pub const INBOUND_SID_PREFIX: &str = "it_";
pub use tasks::{Link, State, Task};
