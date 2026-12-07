// SPDX-License-Identifier: AGPL-3.0-only
//! **What the model calls cost, as they are made** (RFC 0059 §4.2): one entry
//! per call that reported its tokens, with the provider and the model that
//! answered it and the work it was made for — a conversation's turn, a
//! workflow run's step, a subagent a conversation or a run spawned.
//!
//! An AG-UI run reports the calls made within it on `RUN_FINISHED.usage`: it
//! reads the entries of its thread and of the runs it follows, made since it
//! began, as they come (by `seq`), so a run that resumes an interrupted one
//! reports only the calls it made itself — a turn parked on a gate across
//! two runs has each call counted by the run it was made in.
//!
//! Held in memory, a bounded ring: what a stream that is open reads, never
//! an account (the governor keeps the budget, the metrics the totals). A
//! call that reported no tokens at all is no entry: a count agentd does not
//! have is never said as zero.

use std::collections::VecDeque;

use serde_json::{Value, json};

/// How many entries are kept. A stream reads every ~100 ms, so the ring
/// only has to outlast that between reads.
const KEPT: usize = 8192;

/// One model call's tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageEntry {
    /// Its place in the ring's order: a reader takes what is newer than the
    /// last it took.
    pub seq: u64,
    /// When it was recorded (ms).
    pub at: u64,
    /// The conversation (a context key) the call was made for, when it was.
    pub ctx: Option<String>,
    /// The workflow run the call was made for, when it was.
    pub run: Option<String>,
    /// The provider that answered: the `intelligence.providers` name the
    /// model is on, else the connection's configured dialect; `None` when
    /// agentd does not know it.
    pub provider: Option<String>,
    /// The wire model that answered (a fallback's, when it did).
    pub model: Option<String>,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

impl UsageEntry {
    #[cfg_attr(not(feature = "a2a"), allow(dead_code))]
    pub fn to_value(&self) -> Value {
        json!({"seq": self.seq, "at": self.at, "provider": self.provider, "model": self.model,
               "input_tokens": self.input_tokens, "output_tokens": self.output_tokens})
    }
}

/// The ring.
#[derive(Debug, Default)]
pub struct UsageLedger {
    entries: VecDeque<UsageEntry>,
    seq: u64,
}

impl UsageLedger {
    /// Record one call. Nothing for a call that reported no tokens.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        at: u64,
        ctx: Option<&str>,
        run: Option<&str>,
        provider: Option<&str>,
        model: Option<&str>,
        input_tokens: u64,
        output_tokens: u64,
    ) {
        if input_tokens == 0 && output_tokens == 0 {
            return;
        }
        self.seq += 1;
        let own = |s: Option<&str>| s.filter(|s| !s.is_empty()).map(str::to_string);
        self.entries.push_back(UsageEntry {
            seq: self.seq,
            at,
            ctx: own(ctx),
            run: own(run),
            provider: own(provider),
            model: own(model),
            input_tokens,
            output_tokens,
        });
        while self.entries.len() > KEPT {
            self.entries.pop_front();
        }
    }

    /// The entries recorded at `since_ms` or later that `of` claims.
    #[cfg_attr(not(feature = "a2a"), allow(dead_code))]
    pub fn since(&self, since_ms: u64, of: impl Fn(&UsageEntry) -> bool) -> Vec<&UsageEntry> {
        self.entries
            .iter()
            .filter(|e| e.at >= since_ms && of(e))
            .collect()
    }
}

/// Entries summed into AG-UI `TokenUsage`s, one per provider and model, in
/// the order each pair was first seen: `inputTokens`, `outputTokens`,
/// `totalTokens` their sum, and `provider`/`model` only where known. An
/// empty list for no entries — the caller then says no usage at all.
#[cfg_attr(not(feature = "a2a"), allow(dead_code))]
pub fn token_usage<'a>(entries: impl IntoIterator<Item = &'a Value>) -> Vec<Value> {
    let mut sums: Vec<(Option<String>, Option<String>, u64, u64)> = Vec::new();
    for e in entries {
        let provider = e["provider"].as_str().map(str::to_string);
        let model = e["model"].as_str().map(str::to_string);
        let (i, o) = (
            e["input_tokens"].as_u64().unwrap_or(0),
            e["output_tokens"].as_u64().unwrap_or(0),
        );
        if i == 0 && o == 0 {
            continue;
        }
        match sums
            .iter_mut()
            .find(|(p, m, _, _)| *p == provider && *m == model)
        {
            Some(s) => {
                s.2 += i;
                s.3 += o;
            }
            None => sums.push((provider, model, i, o)),
        }
    }
    sums.into_iter()
        .map(|(provider, model, i, o)| {
            let mut u = json!({"inputTokens": i, "outputTokens": o, "totalTokens": i + o});
            if let Some(p) = provider {
                u["provider"] = json!(p);
            }
            if let Some(m) = model {
                u["model"] = json!(m);
            }
            u
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A call that reported nothing is no entry; a reader takes what its
    /// work made since a moment, and the ring forgets the oldest.
    #[test]
    fn the_ledger_keeps_reported_calls_and_reads_them_by_work_and_time() {
        let mut l = UsageLedger::default();
        l.record(10, Some("c1"), None, Some("p"), Some("m"), 0, 0);
        l.record(10, Some("c1"), None, Some("p"), Some("m"), 5, 2);
        l.record(20, None, Some("r1"), None, Some("m2"), 7, 1);
        l.record(30, Some("c2"), None, None, None, 9, 9);
        let mine: Vec<u64> = l
            .since(15, |e| {
                e.ctx.as_deref() == Some("c1") || e.run.as_deref() == Some("r1")
            })
            .iter()
            .map(|e| e.seq)
            .collect();
        assert_eq!(mine, [2]);
        let all: Vec<u64> = l.since(0, |_| true).iter().map(|e| e.seq).collect();
        assert_eq!(all, [1, 2, 3]);
        for i in 0..(KEPT as u64 + 5) {
            l.record(40 + i, None, None, None, None, 1, 1);
        }
        assert_eq!(l.entries.len(), KEPT);
        assert!(l.since(0, |e| e.seq <= 3).is_empty());
    }

    /// Summed per provider and model, totals computed, unknowns left out.
    #[test]
    fn entries_sum_into_token_usage_per_provider_and_model() {
        let e = [
            json!({"provider": "anthropic", "model": "claude", "input_tokens": 10, "output_tokens": 4}),
            json!({"provider": null, "model": "mock", "input_tokens": 3, "output_tokens": 1}),
            json!({"provider": "anthropic", "model": "claude", "input_tokens": 5, "output_tokens": 6}),
            json!({"provider": null, "model": null, "input_tokens": 2, "output_tokens": 0}),
            json!({"provider": "x", "model": "y", "input_tokens": 0, "output_tokens": 0}),
        ];
        assert_eq!(
            token_usage(e.iter()),
            [
                json!({"provider": "anthropic", "model": "claude", "inputTokens": 15, "outputTokens": 10, "totalTokens": 25}),
                json!({"model": "mock", "inputTokens": 3, "outputTokens": 1, "totalTokens": 4}),
                json!({"inputTokens": 2, "outputTokens": 0, "totalTokens": 2}),
            ]
        );
        assert!(token_usage(std::iter::empty()).is_empty());
    }
}
