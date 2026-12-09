// SPDX-License-Identifier: AGPL-3.0-only
//! **The replay cache** for WIMSE proofs (RFC 0060 §5 step 4): a
//! signature's `nonce` or a WPT's `jti`, keyed by the Workload Identifier
//! that made it (http-signature §3, wpt §3.1.4: replay is judged "within
//! the scope of a particular sender"), remembered until the proof expires
//! (plus the skew it was accepted with).
//!
//! Bounded like the webhook `jti` cache (`a2a::inbound`): past
//! [`ReplayCache::capacity`] entries the expired ones go first, and with
//! none expired the proof is refused rather than an unexpired entry
//! forgotten — forgetting one would let its proof be replayed.

use std::collections::HashMap;
use std::sync::Mutex;

/// The kind of proof a key came from: a nonce and a `jti` of the same
/// value are different proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proof {
    /// An HTTP message signature's `nonce`.
    Signature,
    /// A WPT's `jti`.
    Wpt,
    /// A signed response's `nonce`, as its requester sees it.
    Response,
}

/// Why a proof was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Replay {
    /// Seen before, and not yet expired.
    Seen,
    /// The cache is full of unexpired proofs.
    Full,
}

impl std::fmt::Display for Replay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Replay::Seen => write!(f, "the proof was presented before"),
            Replay::Full => write!(f, "the replay cache is full of unexpired proofs"),
        }
    }
}

/// The default bound, as for webhook `jti`s.
pub const DEFAULT_CAPACITY: usize = 65_536;

/// Proofs seen, with the second each may be forgotten at.
#[derive(Debug)]
pub struct ReplayCache {
    capacity: usize,
    seen: Mutex<HashMap<(Proof, String, String), u64>>,
}

impl Default for ReplayCache {
    fn default() -> Self {
        ReplayCache::new(DEFAULT_CAPACITY)
    }
}

impl ReplayCache {
    pub fn new(capacity: usize) -> ReplayCache {
        ReplayCache {
            capacity: capacity.max(1),
            seen: Mutex::new(HashMap::new()),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Take proof `value` of kind `kind` from workload `workload` (its
    /// normalised identifier), to be remembered until `until` (unix
    /// seconds: the proof's expiry plus the skew it was accepted with).
    /// Refused when already taken.
    pub fn take(
        &self,
        kind: Proof,
        workload: &str,
        value: &str,
        until: u64,
        now: u64,
    ) -> Result<(), Replay> {
        let key = (kind, workload.to_string(), value.to_string());
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(exp) = seen.get(&key) {
            if *exp >= now {
                return Err(Replay::Seen);
            }
            // Expired: its proof can no longer verify, so the value may be
            // taken again.
            seen.remove(&key);
        }
        if seen.len() >= self.capacity {
            seen.retain(|_, exp| *exp >= now);
            if seen.len() >= self.capacity {
                return Err(Replay::Full);
            }
        }
        seen.insert(key, until);
        Ok(())
    }

    /// How many proofs are remembered.
    pub fn len(&self) -> usize {
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_proof_is_taken_once_per_workload_and_kind() {
        let c = ReplayCache::default();
        c.take(Proof::Signature, "wimse://td/a", "n1", 160, 100)
            .unwrap();
        assert_eq!(
            c.take(Proof::Signature, "wimse://td/a", "n1", 160, 101),
            Err(Replay::Seen)
        );
        // Another workload's nonce of the same value is its own.
        c.take(Proof::Signature, "wimse://td/b", "n1", 160, 101)
            .unwrap();
        // A jti of the same value is another proof.
        c.take(Proof::Wpt, "wimse://td/a", "n1", 160, 101).unwrap();
        // Once expired it is forgotten.
        c.take(Proof::Signature, "wimse://td/a", "n1", 300, 161)
            .unwrap();
        assert_eq!(c.len(), 3);
    }

    #[test]
    fn a_full_cache_sheds_expired_proofs_and_never_unexpired_ones() {
        let c = ReplayCache::new(2);
        c.take(Proof::Wpt, "w", "a", 110, 100).unwrap();
        c.take(Proof::Wpt, "w", "b", 200, 100).unwrap();
        assert_eq!(c.take(Proof::Wpt, "w", "c", 200, 105), Err(Replay::Full));
        // `a` expired at 110: room again.
        c.take(Proof::Wpt, "w", "c", 200, 111).unwrap();
        assert_eq!(c.take(Proof::Wpt, "w", "b", 200, 112), Err(Replay::Seen));
    }
}
