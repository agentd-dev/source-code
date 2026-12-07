// SPDX-License-Identifier: AGPL-3.0-only
//! **What the model calls cost, as they are made** (RFC 0059 §4.2): one entry
//! per call that reported its tokens, with the provider and the model that
//! answered it and the work it was made for — a conversation's turn, a
//! workflow run's step, a subagent a conversation or a run spawned.
//!
//! Each entry keeps the parts of its totals the provider named — the
//! reasoning tokens of its output, the cache reads and writes of its input —
//! and only those: a part the provider did not report is absent, never zero.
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

use serde_json::{Map, Value, json};

use crate::wire::intel::Usage;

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
    /// The A2A task whose turn the call was made for, when it was: what
    /// tells two runs of one conversation's calls apart.
    pub task: Option<String>,
    /// The provider that answered: the `intelligence.providers` name the
    /// model is on, else the connection's configured dialect; `None` when
    /// agentd does not know it.
    pub provider: Option<String>,
    /// The wire model that answered (a fallback's, when it did).
    pub model: Option<String>,
    /// The call's tokens, with the parts the provider named.
    pub usage: Usage,
}

impl UsageEntry {
    #[cfg_attr(not(feature = "a2a"), allow(dead_code))]
    pub fn to_value(&self) -> Value {
        let mut v = json!({"seq": self.seq, "at": self.at, "provider": self.provider,
                           "model": self.model});
        if let (Value::Object(o), Ok(Value::Object(u))) = (&mut v, serde_json::to_value(self.usage))
        {
            o.extend(u);
        }
        v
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
        task: Option<&str>,
        provider: Option<&str>,
        model: Option<&str>,
        usage: Usage,
    ) {
        if usage.total() == 0 {
            return;
        }
        self.seq += 1;
        let own = |s: Option<&str>| s.filter(|s| !s.is_empty()).map(str::to_string);
        self.entries.push_back(UsageEntry {
            seq: self.seq,
            at,
            ctx: own(ctx),
            run: own(run),
            task: own(task),
            provider: own(provider),
            model: own(model),
            usage,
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

/// The AG-UI names of the parts of a total, by the neutral record's.
const PARTS: [(&str, &str); 3] = [
    ("reasoning_tokens", "reasoningTokens"),
    ("cached_input_tokens", "cachedInputTokens"),
    ("cache_write_input_tokens", "cacheWriteInputTokens"),
];

/// Entries summed into AG-UI `TokenUsage`s, one per provider and model, in
/// the order each pair was first seen: `inputTokens`, `outputTokens`,
/// `totalTokens` their sum, `provider`/`model` only where known, and each of
/// `reasoningTokens`, `cachedInputTokens`, `cacheWriteInputTokens` summed
/// over the calls that reported it — present only when one did. An empty
/// list for no entries — the caller then says no usage at all.
#[cfg_attr(not(feature = "a2a"), allow(dead_code))]
pub fn token_usage<'a>(entries: impl IntoIterator<Item = &'a Value>) -> Vec<Value> {
    struct Sum {
        provider: Option<String>,
        model: Option<String>,
        input: u64,
        output: u64,
        parts: [Option<u64>; 3],
    }
    let mut sums: Vec<Sum> = Vec::new();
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
        let at = match sums
            .iter()
            .position(|s| s.provider == provider && s.model == model)
        {
            Some(at) => at,
            None => {
                sums.push(Sum {
                    provider,
                    model,
                    input: 0,
                    output: 0,
                    parts: [None; 3],
                });
                sums.len() - 1
            }
        };
        let s = &mut sums[at];
        s.input += i;
        s.output += o;
        for (k, (name, _)) in PARTS.iter().enumerate() {
            if let Some(n) = e[*name].as_u64() {
                s.parts[k] = Some(s.parts[k].unwrap_or(0) + n);
            }
        }
    }
    sums.into_iter()
        .map(|s| {
            let mut u = Map::new();
            if let Some(p) = s.provider {
                u.insert("provider".into(), json!(p));
            }
            if let Some(m) = s.model {
                u.insert("model".into(), json!(m));
            }
            u.insert("inputTokens".into(), json!(s.input));
            u.insert("outputTokens".into(), json!(s.output));
            u.insert("totalTokens".into(), json!(s.input + s.output));
            for (k, (_, agui)) in PARTS.iter().enumerate() {
                if let Some(n) = s.parts[k] {
                    u.insert((*agui).into(), json!(n));
                }
            }
            Value::Object(u)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(i: u64, o: u64) -> Usage {
        Usage {
            input_tokens: i,
            output_tokens: o,
            ..Default::default()
        }
    }

    /// A call that reported nothing is no entry; a reader takes what its
    /// work made since a moment, and the ring forgets the oldest.
    #[test]
    fn the_ledger_keeps_reported_calls_and_reads_them_by_work_and_time() {
        let mut l = UsageLedger::default();
        l.record(
            10,
            Some("c1"),
            None,
            None,
            Some("p"),
            Some("m"),
            tokens(0, 0),
        );
        l.record(
            10,
            Some("c1"),
            None,
            Some("t1"),
            Some("p"),
            Some("m"),
            tokens(5, 2),
        );
        l.record(20, None, Some("r1"), None, None, Some("m2"), tokens(7, 1));
        l.record(30, Some("c2"), None, None, None, None, tokens(9, 9));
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
            l.record(40 + i, None, None, None, None, None, tokens(1, 1));
        }
        assert_eq!(l.entries.len(), KEPT);
        assert!(l.since(0, |e| e.seq <= 3).is_empty());
    }

    /// An entry says the parts it has, and only those.
    #[test]
    fn an_entry_says_only_the_parts_its_provider_named() {
        let mut l = UsageLedger::default();
        let mut u = tokens(100, 20);
        u.reasoning_tokens = Some(8);
        u.cached_input_tokens = Some(0);
        l.record(1, None, None, None, None, Some("m"), u);
        let v = l.since(0, |_| true)[0].to_value();
        assert_eq!(v["reasoning_tokens"], 8);
        assert_eq!(
            v["cached_input_tokens"], 0,
            "a reported zero is the provider's"
        );
        assert!(v.get("cache_write_input_tokens").is_none(), "{v}");
    }

    /// Summed per provider and model, totals computed, unknowns left out;
    /// a part summed over the calls that reported it, absent when none did.
    #[test]
    fn entries_sum_into_token_usage_per_provider_and_model() {
        let e = [
            json!({"provider": "anthropic", "model": "claude", "input_tokens": 10, "output_tokens": 4,
                   "cached_input_tokens": 6, "cache_write_input_tokens": 2}),
            json!({"provider": null, "model": "mock", "input_tokens": 3, "output_tokens": 1}),
            json!({"provider": "anthropic", "model": "claude", "input_tokens": 5, "output_tokens": 6,
                   "cached_input_tokens": 3}),
            json!({"provider": null, "model": null, "input_tokens": 2, "output_tokens": 0}),
            json!({"provider": "x", "model": "y", "input_tokens": 0, "output_tokens": 0}),
            json!({"provider": "openai", "model": "o", "input_tokens": 9, "output_tokens": 9,
                   "reasoning_tokens": 4}),
        ];
        assert_eq!(
            token_usage(e.iter()),
            [
                json!({"provider": "anthropic", "model": "claude", "inputTokens": 15, "outputTokens": 10,
                       "totalTokens": 25, "cachedInputTokens": 9, "cacheWriteInputTokens": 2}),
                json!({"model": "mock", "inputTokens": 3, "outputTokens": 1, "totalTokens": 4}),
                json!({"inputTokens": 2, "outputTokens": 0, "totalTokens": 2}),
                json!({"provider": "openai", "model": "o", "inputTokens": 9, "outputTokens": 9,
                       "totalTokens": 18, "reasoningTokens": 4}),
            ]
        );
        assert!(token_usage(std::iter::empty()).is_empty());
    }
}
