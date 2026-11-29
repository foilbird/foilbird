// SPDX-License-Identifier: Apache-2.0
//! `foilctl journal -f` and `dmesg -f` on the client, with no new RPC: foilctl polls ReadJournal (from the second of
//! the last entry it printed, `since_unix`) or ReadKernelLog (its last entries) every `--interval` seconds, and prints
//! each entry once, in order. A poll overlaps the one before (the same second, or the same last entries of the kernel
//! log); `Follow::take` keeps only the entries not printed yet. An entry older than the second of the last printed one
//! that arrives late is not printed (the journal query would not return it either).
use crate::pb::JournalEntry;
use std::collections::HashSet;

/// What identifies an entry between two polls: time, pid, identifier, unit and text.
type Key = (i64, u32, String, String, String);

fn key(e: &JournalEntry) -> Key {
    (e.realtime_usec, e.pid, e.identifier.clone(), e.unit.clone(), e.message.clone())
}

/// The state of one follow: the floor (the start of the second of the last printed entry, microseconds) and the
/// entries printed at or after it.
#[derive(Default)]
pub struct Follow {
    floor: i64,
    seen: HashSet<Key>,
}

impl Follow {
    /// The entries of one poll not printed yet, in time order (a stable sort: the agent's order within one
    /// microsecond); they count as printed from now on.
    pub fn take(&mut self, mut entries: Vec<JournalEntry>) -> Vec<JournalEntry> {
        entries.sort_by_key(|e| e.realtime_usec);
        let mut out = Vec::new();
        for e in entries {
            if e.realtime_usec < self.floor || !self.seen.insert(key(&e)) {
                continue;
            }
            out.push(e);
        }
        if let Some(last) = out.last() {
            self.floor = self.floor.max(last.realtime_usec.div_euclid(1_000_000) * 1_000_000);
            let floor = self.floor;
            self.seen.retain(|k| k.0 >= floor);
        }
        out
    }

    /// `since_unix` of the next ReadJournal: the second of the last printed entry (0 before any).
    pub fn since_unix(&self) -> i64 {
        self.floor / 1_000_000
    }
}

/// `--interval`: seconds between two polls, at least 1 (default 2).
pub fn interval(v: Option<i64>) -> Result<u64, String> {
    match v.unwrap_or(2) {
        n if n >= 1 => Ok(n as u64),
        n => Err(format!("--interval {n}: at least 1 (seconds)")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(t: i64, msg: &str) -> JournalEntry {
        JournalEntry { realtime_usec: t, priority: 6, unit: "foil-agent.service".into(), identifier: "foil-agent".into(), pid: 7, message: msg.into() }
    }
    fn msgs(v: &[JournalEntry]) -> Vec<&str> {
        v.iter().map(|x| x.message.as_str()).collect()
    }

    #[test]
    fn overlapping_polls_print_each_entry_once_in_order() {
        let mut f = Follow::default();
        assert_eq!(f.since_unix(), 0);
        // first poll: the last entries
        assert_eq!(msgs(&f.take(vec![e(1_000_000_100, "a"), e(1_000_000_200, "b")])), ["a", "b"]);
        assert_eq!(f.since_unix(), 1000);
        // the next poll starts at that second: b again, then c and d (given out of order)
        assert_eq!(msgs(&f.take(vec![e(1_000_000_200, "b"), e(1_002_000_000, "d"), e(1_000_500_000, "c")])), ["c", "d"]);
        assert_eq!(f.since_unix(), 1002);
        // nothing new, and an old entry that arrives late
        assert!(f.take(vec![e(1_002_000_000, "d"), e(1_000_000_300, "late")]).is_empty());
        assert_eq!(f.since_unix(), 1002);
        // two entries in the same microsecond with different text are two entries
        assert_eq!(msgs(&f.take(vec![e(1_003_000_000, "x"), e(1_003_000_000, "y")])), ["x", "y"]);
        assert_eq!(msgs(&f.take(vec![e(1_003_000_000, "x"), e(1_003_000_000, "y"), e(1_003_000_001, "z")])), ["z"]);
    }

    #[test]
    fn kernel_log_polls_return_the_same_last_entries() {
        // ReadKernelLog has no since: every poll returns its last entries; only the new ones are printed
        let mut f = Follow::default();
        assert_eq!(msgs(&f.take(vec![e(5, "k1"), e(6, "k2"), e(7, "k3")])), ["k1", "k2", "k3"]);
        assert_eq!(msgs(&f.take(vec![e(6, "k2"), e(7, "k3"), e(8, "k4")])), ["k4"]);
        assert!(f.take(vec![e(7, "k3"), e(8, "k4")]).is_empty());
    }

    #[test]
    fn interval_at_least_one_second() {
        assert_eq!(interval(None), Ok(2));
        assert_eq!(interval(Some(1)), Ok(1));
        assert!(interval(Some(0)).unwrap_err().contains("at least 1"));
        assert!(interval(Some(-3)).is_err());
    }
}
