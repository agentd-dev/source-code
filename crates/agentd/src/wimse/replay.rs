// SPDX-License-Identifier: AGPL-3.0-only
//! **The replay cache** for WIMSE proofs (RFC 0060 §5 step 4): a
//! signature's `nonce` or a WPT's `jti`, keyed by the Workload Identifier
//! that made it (http-signature §3, wpt §3.1.4: replay is judged "within
//! the scope of a particular sender"), remembered until the proof expires
//! (plus the skew it was accepted with).
//!
//! An unexpired entry is never forgotten: forgetting one would let its
//! proof be replayed. So a cache that is full refuses — and it refuses the
//! workload that filled it, not everyone:
//! - each workload holds at most [`PER_WORKLOAD`] unexpired proofs, and
//!   past that its own next proof is refused;
//! - past [`ReplayCache::capacity`] proofs in all, a workload holding more
//!   than its fair share (the capacity over the workloads present) is
//!   refused, and the others still get in, up to twice the capacity.
//!
//! Expired entries go in time order from a per-workload heap, amortised
//! O(log n) per proof; nothing scans the whole cache under the lock.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::sync::Mutex;

/// The kind of proof a key came from: a nonce and a `jti` of the same
/// value are different proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Proof {
    /// An HTTP message signature's `nonce`.
    Signature,
    /// A WPT's `jti`.
    Wpt,
}

/// Why a proof was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Replay {
    /// Seen before, and not yet expired.
    Seen,
    /// This workload holds as many unexpired proofs as it may.
    Full,
}

impl std::fmt::Display for Replay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Replay::Seen => write!(f, "the proof was presented before"),
            Replay::Full => write!(
                f,
                "this workload holds as many unexpired proofs as the replay cache keeps for it"
            ),
        }
    }
}

/// The default bound on proofs in all.
pub const DEFAULT_CAPACITY: usize = 65_536;

/// The most unexpired proofs one workload holds: 4096 over a proof's
/// five-minute life is ~13 requests a second, sustained.
pub const PER_WORKLOAD: usize = 4096;

/// One workload's proofs: each value with the second it may be forgotten
/// at, and the same in time order.
#[derive(Debug, Default)]
struct Held {
    seen: HashMap<(Proof, String), u64>,
    order: BinaryHeap<Reverse<(u64, Proof, String)>>,
}

impl Held {
    /// Forget what expired before `now`.
    fn expire(&mut self, now: u64) {
        while let Some(Reverse((until, _, _))) = self.order.peek() {
            if *until >= now {
                break;
            }
            let Some(Reverse((until, kind, value))) = self.order.pop() else {
                break;
            };
            // A value taken again after it expired has a later deadline:
            // only the entry this heap item is for goes.
            let key = (kind, value);
            if self.seen.get(&key) == Some(&until) {
                self.seen.remove(&key);
            }
        }
    }
}

#[derive(Debug, Default)]
struct Inner {
    by_workload: HashMap<String, Held>,
    total: usize,
}

/// Proofs seen, by workload.
#[derive(Debug)]
pub struct ReplayCache {
    capacity: usize,
    per_workload: usize,
    inner: Mutex<Inner>,
}

impl Default for ReplayCache {
    fn default() -> Self {
        ReplayCache::new(DEFAULT_CAPACITY)
    }
}

impl ReplayCache {
    pub fn new(capacity: usize) -> ReplayCache {
        ReplayCache::with_bounds(capacity, PER_WORKLOAD)
    }

    /// A cache of `capacity` proofs in all and `per_workload` for each.
    pub fn with_bounds(capacity: usize, per_workload: usize) -> ReplayCache {
        ReplayCache {
            capacity: capacity.max(1),
            per_workload: per_workload.max(1),
            inner: Mutex::new(Inner::default()),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Take proof `value` of kind `kind` from workload `workload` (its
    /// normalised identifier), to be remembered until `until` (unix
    /// seconds: the proof's expiry plus the skew it was accepted with).
    /// Refused when already taken, or when this workload may hold no more.
    pub fn take(
        &self,
        kind: Proof,
        workload: &str,
        value: &str,
        until: u64,
        now: u64,
    ) -> Result<(), Replay> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let workloads = inner.by_workload.len().max(1);
        let total = inner.total;
        let held = inner.by_workload.entry(workload.to_string()).or_default();
        let before = held.seen.len();
        held.expire(now);
        let total = total - (before - held.seen.len());
        let mine = held.seen.len();
        let key = (kind, value.to_string());
        let outcome = if held.seen.contains_key(&key) {
            Err(Replay::Seen)
        } else if mine >= self.per_workload
            // Past the capacity, the workload over its fair share is the
            // one refused; past twice it, everyone is (the memory bound).
            || (total >= self.capacity && mine >= self.capacity / workloads)
            || total >= self.capacity.saturating_mul(2)
        {
            Err(Replay::Full)
        } else {
            held.seen.insert(key.clone(), until);
            held.order.push(Reverse((until, key.0, key.1)));
            Ok(())
        };
        if held.seen.is_empty() {
            inner.by_workload.remove(workload);
        }
        inner.total = total + usize::from(outcome.is_ok());
        outcome
    }

    /// How many proofs are remembered.
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).total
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
        // a's expired jti went with it; b's is shed when b is next seen.
        assert_eq!(c.len(), 2);
    }

    #[test]
    fn a_full_cache_sheds_expired_proofs_and_never_unexpired_ones() {
        let c = ReplayCache::with_bounds(2, 2);
        c.take(Proof::Wpt, "w", "a", 110, 100).unwrap();
        c.take(Proof::Wpt, "w", "b", 200, 100).unwrap();
        assert_eq!(c.take(Proof::Wpt, "w", "c", 200, 105), Err(Replay::Full));
        // `a` expired at 110: room again.
        c.take(Proof::Wpt, "w", "c", 200, 111).unwrap();
        assert_eq!(c.take(Proof::Wpt, "w", "b", 200, 112), Err(Replay::Seen));
        assert_eq!(c.len(), 2);
    }

    /// Finding 4: one process-wide cache, refusing everyone once full, let
    /// any workload of a trusted domain lock every other one out by filling
    /// it. Now the one that filled it is refused, and the others get in.
    #[test]
    fn one_workload_filling_the_cache_locks_out_only_itself() {
        let c = ReplayCache::with_bounds(100, 1000);
        // A quiet workload already holds some.
        for i in 0..5 {
            c.take(Proof::Wpt, "quiet", &format!("q{i}"), 400, 100)
                .unwrap();
        }
        let mut refused_at = None;
        for i in 0..1000 {
            if c.take(Proof::Wpt, "noisy", &format!("n{i}"), 400, 100)
                .is_err()
            {
                refused_at = Some(i);
                break;
            }
        }
        assert!(refused_at.is_some(), "the noisy workload was never refused");
        // Everyone else still gets in.
        c.take(Proof::Wpt, "quiet", "q-next", 400, 100).unwrap();
        c.take(Proof::Wpt, "newcomer", "x", 400, 100).unwrap();
        // And a workload alone is bounded by its own cap.
        let c = ReplayCache::with_bounds(1_000_000, 3);
        for i in 0..3 {
            c.take(Proof::Wpt, "w", &format!("{i}"), 400, 100).unwrap();
        }
        assert_eq!(c.take(Proof::Wpt, "w", "x", 400, 100), Err(Replay::Full));
        c.take(Proof::Wpt, "v", "x", 400, 100).unwrap();
    }

    /// Expiry is in time order, whatever order proofs came in.
    #[test]
    fn expiry_follows_the_deadlines_not_the_arrivals() {
        let c = ReplayCache::with_bounds(10, 10);
        c.take(Proof::Wpt, "w", "late", 500, 100).unwrap();
        c.take(Proof::Wpt, "w", "early", 150, 100).unwrap();
        c.take(Proof::Wpt, "w", "x", 600, 200).unwrap();
        assert_eq!(c.len(), 2);
        assert_eq!(c.take(Proof::Wpt, "w", "late", 700, 201), Err(Replay::Seen));
        c.take(Proof::Wpt, "w", "early", 700, 201).unwrap();
    }
}
