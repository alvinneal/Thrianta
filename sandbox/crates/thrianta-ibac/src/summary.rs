//! CMT-10, IBAC-32: what a commit changes, for the question about it. The scope of a task
//! is a guess, so a change outside of it is no reason to stop. It is one to look at.

use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

/// Of each list. All others are counted.
const MAX_ENTRIES: usize = 256;
/// Of each list, so that the record fits in the log (SEC-19).
const MAX_BYTES: usize = 24 * 1024;
const MAX_DIRECTORIES: usize = 32;

/// One file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Such as "new src/a.rs". Escaped.
    pub change: String,
    /// The rules that have something to say about it: "pack/id: text". Escaped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    /// One of them asks or refuses.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stopped: bool,
}

impl Entry {
    fn size(&self) -> usize {
        let rules = self.rules.iter().map(|r| r.len().saturating_add(4));
        rules.fold(self.change.len().saturating_add(40), usize::saturating_add)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listed {
    pub entries: Vec<Entry>,
    /// Of the entries, with those that did not fit.
    pub total: u32,
    /// How many did not fit, by the first directory. Escaped.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub more: BTreeMap<String, u32>,
}

impl Listed {
    /// `directory`: the first one of the path, escaped.
    fn add(&mut self, entry: Entry, directory: &str) {
        self.total = self.total.saturating_add(1);
        let size = |e: &Self| {
            e.entries
                .iter()
                .fold(0_usize, |n, e| n.saturating_add(e.size()))
        };
        let full = |e: &Self| {
            e.entries.len() >= MAX_ENTRIES || size(e).saturating_add(entry.size()) > MAX_BYTES
        };
        // Whoever adds many harmless files must not hide the one that a rule asks about.
        while entry.stopped && full(self) {
            let Some(at) = self.entries.iter().rposition(|e| !e.stopped) else {
                break;
            };
            self.entries.remove(at);
            self.left_out("(elsewhere)");
        }
        if full(self) {
            self.left_out(directory);
        } else {
            self.entries.push(entry);
        }
    }

    fn left_out(&mut self, directory: &str) {
        let known = self.more.contains_key(directory) || self.more.len() < MAX_DIRECTORIES;
        let directory = if known { directory } else { "(elsewhere)" };
        let n = self.more.entry(directory.to_owned()).or_default();
        *n = n.saturating_add(1);
    }
}

/// Of one commit. Recorded with the decision about it as a whole.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    /// Where a task like this is not expected to change anything.
    pub outside: Listed,
    /// Not outside, and a rule asks or refuses.
    pub asked: Listed,
    pub inside: Listed,
}

impl Summary {
    pub fn add(&mut self, entry: Entry, outside: bool) {
        let place = entry.change.split_once(' ').map_or("", |(_, path)| path);
        let place = place.split_once('/').map_or("(top)", |(first, _)| first);
        let place = place.to_owned();
        let list = if outside {
            &mut self.outside
        } else if entry.stopped {
            &mut self.asked
        } else {
            &mut self.inside
        };
        list.add(entry, &place);
    }

    /// Whether a person has to see it before anything is applied, also where nothing else
    /// asks.
    #[must_use]
    pub fn needs_a_look(&self) -> bool {
        self.outside.total > 0 || self.asked.total > 0
    }
}

/// For a terminal, and safe for it (SEC-14).
impl fmt::Display for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (title, list) in [
            ("OUTSIDE OF THE SCOPE OF THE TASK", &self.outside),
            ("In its scope, and a rule asks", &self.asked),
            ("In its scope", &self.inside),
        ] {
            if list.total == 0 {
                continue;
            }
            writeln!(f, "{title} ({}):", list.total)?;
            let mut done = BTreeSet::new();
            for first in &list.entries {
                if !done.insert(&first.rules) {
                    continue;
                }
                for rule in &first.rules {
                    writeln!(f, "  {rule}")?;
                }
                let same = list.entries.iter().filter(|e| e.rules == first.rules);
                for entry in same {
                    writeln!(f, "    {}", entry.change)?;
                }
            }
            for (directory, n) in &list.more {
                writeln!(f, "    and {n} more in {directory}")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(change: &str, stopped: bool) -> Entry {
        Entry {
            change: change.into(),
            rules: vec!["scope-drift/unexpected: x".into()],
            stopped,
        }
    }

    #[test]
    fn cmt10_nothing_hides_among_many() {
        let mut all = Summary::default();
        for n in 0..1000 {
            all.add(entry(&format!("new gen/{n}.js"), false), true);
        }
        all.add(entry("change .github/workflows/ci.yml", true), true);
        all.add(entry("change deploy/run.sh", false), true);
        assert_eq!(all.outside.total, 1002);
        assert!(all.needs_a_look());
        let shown = all.to_string();
        assert!(shown.starts_with("OUTSIDE OF THE SCOPE OF THE TASK (1002):\n"));
        assert!(
            shown.contains("    change .github/workflows/ci.yml\n"),
            "{shown}"
        );
        assert!(shown.contains(" more in gen\n"), "{shown}");
        assert!(shown.contains("and 1 more in deploy\n"), "{shown}");
        let left: u32 = all.outside.more.values().sum();
        assert_eq!(all.outside.entries.len() as u32 + left, 1002);
    }

    /// SEC-19
    #[test]
    fn sec19_it_fits_in_the_log() {
        let mut all = Summary::default();
        for n in 0..3000 {
            let long = format!("new {n}{}/x", "\\u{0}".repeat(60));
            for (outside, stopped) in [(true, true), (true, false), (false, true), (false, false)] {
                all.add(entry(&long, stopped), outside);
            }
        }
        let size = serde_json::to_vec(&all).unwrap().len();
        assert!(size < 200 * 1024, "{size}");
    }
}
