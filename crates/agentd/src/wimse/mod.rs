// SPDX-License-Identifier: AGPL-3.0-only
//! **WIMSE workload identity** (RFC 0060): agentd as a workload that proves
//! which workload it is, and checks which workload is calling it.
//!
//! The IETF WIMSE drafts this follows (all Internet-Drafts):
//! draft-ietf-wimse-identifier-04 ([`identifier`]),
//! draft-ietf-wimse-workload-creds-03 ([`wit`]),
//! draft-ietf-wimse-http-signature-09 ([`httpsig`]) and
//! draft-ietf-wimse-wpt-02 ([`wpt`]). agentd does not issue credentials:
//! its own Workload Identity Token and key come from the platform, as files
//! or over the SPIFFE Workload API ([`identity`], [`workload_api`]).
//!
//! This module is the library both directions are built on — pure
//! functions over abstract messages, so the outbound HTTP clients and the
//! listener wrap their own request types around them:
//!
//! - **sign**: [`httpsig::sign_request`], [`httpsig::sign_response`],
//!   [`wpt::mint`], with the current [`identity::Identity`] from an
//!   [`identity::IdentitySource`];
//! - **verify**: [`wit::verify`] for a caller's WIT against the configured
//!   [`wit::Anchors`], then [`httpsig::verify_request`] /
//!   [`httpsig::verify_response`] or [`wpt::verify`], then a
//!   [`replay::ReplayCache`];
//! - **policy**: [`identifier::Pattern`] for `match.workload`.
//!
//! Every verification failure comes back as a precise reason for the log;
//! a caller answers all of them with one opaque error (http-signature §3.6,
//! wpt §2.1). The WIT and the key never reach a log line from here.

pub mod httpsig;
pub mod identifier;
pub mod identity;
pub mod inbound;
pub mod jose;
pub mod outbound;
pub mod replay;
pub mod sf;
pub mod wit;
pub mod workload_api;
pub mod wpt;

/// The `tag` of a WIMSE HTTP message signature (http-signature §3).
pub const TAG: &str = "wimse-workload-to-workload";

/// The longest a proof may live from `created` (or now) to `expires` (or
/// `exp`): RFC 0060 §5 holds both proofs to five minutes.
pub const MAX_PROOF_LIFETIME_S: u64 = 300;

/// How long a proof agentd makes lives (RFC 0060 §4): a minute.
pub const PROOF_TTL_S: u64 = 60;

/// Unix seconds now.
pub fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `n` bytes from the operating system's CSPRNG (ring's `SystemRandom`).
pub fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    use ring::rand::SecureRandom;
    let mut b = [0u8; N];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| "the system random number generator failed".to_string())?;
    Ok(b)
}

/// The base64url SHA-256 of `bytes`: `wth`, `tth` and `oth` values (wpt §2).
pub fn hash_b64(bytes: &[u8]) -> String {
    crate::b64::url_nopad(&crate::sha::sha256(bytes))
}

/// Where this process's identity sources report ([`identity::Event`]):
/// the daemon installs a logger at start, so `wimse.identity.*` reach the
/// log and the `_runtime` stream. A child installs none.
static OBSERVER: std::sync::OnceLock<identity::Observer> = std::sync::OnceLock::new();

/// Install the process's identity observer; the first one stays.
pub fn set_observer(o: identity::Observer) {
    let _ = OBSERVER.set(o);
}

/// An observer that forwards to the installed one, whenever it is.
pub(crate) fn forwarding_observer() -> identity::Observer {
    std::sync::Arc::new(|e: &identity::Event| {
        if let Some(o) = OBSERVER.get() {
            o(e);
        }
    })
}

/// A `*`-glob: at most one `*`, matching any run of characters (`/`
/// included), everything else literal — the semantics of the principal
/// table's `san`/`sub` rules, so a `workload` rule reads like them.
pub fn glob(pattern: &str, s: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == s,
        Some((pre, post)) => {
            s.len() >= pre.len() + post.len() && s.starts_with(pre) && s.ends_with(post)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matches_one_star_across_segments() {
        assert!(glob("/billing/*", "/billing/api"));
        assert!(glob("/billing/*", "/billing/eu/api"));
        assert!(glob("/billing/*", "/billing/"));
        assert!(!glob("/billing/*", "/billing"));
        assert!(glob("*", "/anything"));
        assert!(glob("/a/*/z", "/a/b/c/z"));
        assert!(!glob("/a/*/z", "/a/z"));
        assert!(glob("/exact", "/exact"));
        assert!(!glob("/exact", "/exact/"));
    }

    #[test]
    fn hashes_are_base64url_sha256() {
        // The WPT draft's example: wth of its WIT (Figure 5).
        let wit = "eyJhbGciOiJFUzI1NiIsImtpZCI6Ikp1bmUgNSIsInR5cCI6IndpdCtqd3QifQ.eyJjbmYiOnsiandrIjp7ImFsZyI6IkVkRFNBIiwiY3J2IjoiRWQyNTUxOSIsImt0eSI6Ik9LUCIsIngiOiIxQ1hYdmZsTl9MVlZzSXNZWHNVdkIwM0ptbEdXZUNIcVFWdW91Q0Y5MmJnIn19LCJleHAiOjE3NDU1MTI1MTAsImlhdCI6MTc0NTUwODkxMCwianRpIjoieC1fMUNUTDJjY2EzQ1NFNGN3Yl9sIiwic3ViIjoid2ltc2U6Ly9leGFtcGxlLmNvbS9zcGVjaWZpYy13b3JrbG9hZCJ9.ohKJ50QaW8ydALJwaA0Sz4ys3hcN_1S-aTZBytMGc3u8QWUmn5uxUDSonoZFAfZk1Ro1kR4vE_xa7mvoE37R-Q";
        assert_eq!(
            hash_b64(wit.as_bytes()),
            "X9wiPgq3jlSGzAegHCGhNO1lJgUbDoI1Mjkat5QHJB0"
        );
    }
}
