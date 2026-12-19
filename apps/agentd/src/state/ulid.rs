// SPDX-License-Identifier: AGPL-3.0-only
//! A dependency-free **ULID** (Universally Unique Lexicographically Sortable
//! Identifier): 48-bit ms timestamp + 80 random bits, Crockford base32, 26
//! chars, monotonic within one process for the same millisecond. Used for
//! inbox events, runs, artifacts, audit records — sortable by time in the
//! store's `list` and stable across restarts.

use std::sync::Mutex;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

struct Last {
    ms: u64,
    rand: u128, // low 80 bits used
}

static LAST: Mutex<Last> = Mutex::new(Last { ms: 0, rand: 0 });

/// A new ULID for `now`.
pub fn new() -> String {
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    // The clock is read under the lock, so the thread that encodes last has
    // read the clock last; and never below the last ULID's millisecond, so
    // a wall clock stepped back keeps the order too.
    let mut ms = super::now_ms();
    let rand = if ms <= last.ms {
        ms = last.ms;
        // Same (or an earlier) millisecond: the next value; past the 80
        // bits, the next millisecond from zero, never a wrap backwards.
        let next = last.rand + 1;
        if next >> 80 != 0 {
            ms += 1;
            0
        } else {
            next
        }
    } else {
        random80()
    };
    last.ms = ms;
    last.rand = rand;
    encode(ms, rand)
}

/// The timestamp (ms) encoded in a ULID, if it parses.
pub fn timestamp_ms(ulid: &str) -> Option<u64> {
    if ulid.len() != 26 {
        return None;
    }
    let mut ts: u64 = 0;
    for c in ulid.bytes().take(10) {
        let v = decode_char(c)?;
        ts = (ts << 5) | v as u64;
    }
    Some(ts)
}

fn encode(ms: u64, rand: u128) -> String {
    let mut out = [0u8; 26];
    let mut t = ms;
    for i in (0..10).rev() {
        out[i] = ALPHABET[(t & 31) as usize];
        t >>= 5;
    }
    let mut r = rand;
    for i in (10..26).rev() {
        out[i] = ALPHABET[(r & 31) as usize];
        r >>= 5;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_char(c: u8) -> Option<u8> {
    ALPHABET
        .iter()
        .position(|&a| a == c.to_ascii_uppercase())
        .map(|p| p as u8)
}

fn random80() -> u128 {
    let mut buf = [0u8; 16];
    let ok = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut buf))
        .is_ok();
    if !ok {
        // Fallback: a splitmix over time+pid+counter (never the primary path
        // on Linux, but never a duplicate within a process either).
        static CTR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seed = super::now_ms()
            ^ (std::process::id() as u64).rotate_left(32)
            ^ CTR.fetch_add(0x9E37_79B9_7F4A_7C15, std::sync::atomic::Ordering::Relaxed);
        let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut mix = || {
            z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut x = z;
            x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            x ^ (x >> 31)
        };
        let a = mix();
        let b = mix();
        buf[..8].copy_from_slice(&a.to_le_bytes());
        buf[8..].copy_from_slice(&b.to_le_bytes());
    }
    u128::from_le_bytes(buf) & ((1u128 << 80) - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ulids_are_26_chars_sortable_and_unique() {
        let a = new();
        let b = new();
        assert_eq!(a.len(), 26);
        assert!(a.bytes().all(|c| ALPHABET.contains(&c)));
        assert_ne!(a, b);
        assert!(a < b, "monotonic within a process: {a} < {b}");
        let ts = timestamp_ms(&a).unwrap();
        let now = super::super::now_ms();
        assert!(now >= ts && now - ts < 5_000);
        assert_eq!(timestamp_ms("short"), None);
        // From many threads at once, each thread's own stay ordered and all
        // are unique (the clock was read before the lock, so a thread that
        // read an earlier millisecond could encode after a later one).
        let per: Vec<Vec<String>> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..8)
                .map(|_| s.spawn(|| (0..2000).map(|_| new()).collect::<Vec<_>>()))
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for ids in &per {
            assert!(
                ids.windows(2).all(|w| w[0] < w[1]),
                "one thread's ULIDs out of order"
            );
        }
        let all: std::collections::BTreeSet<&String> = per.iter().flatten().collect();
        assert_eq!(all.len(), 8 * 2000, "a ULID was issued twice");
        // Many in a tight loop stay unique and ordered.
        let mut prev = new();
        for _ in 0..1000 {
            let n = new();
            assert!(n > prev);
            prev = n;
        }
    }
}
