//! IR-10: what the rules want to know about the contents of a commit. The launcher finds it
//! out, as the user, and only the result goes to the daemon (SEC-08): names of packages, files
//! and hosts, and numbers. Never a line (SEC-12).
//!
//! The agent wrote all of it. What is too large or cannot be read is never left out silently:
//! it is reported as something that nobody has looked at.

use crate::RunError;
use rustix::fs::FileType;
use std::os::unix::ffi::OsStrExt as _;
use thrianta_commit::{
    content::Both,
    set::{Item, To},
};
use thrianta_common::{event::IbacRecord, grant::PROJECT};
use thrianta_ibac::{
    class::{Classes, PathClass},
    deps::{self, Packages},
    judge::diff::{Change, Diff},
    request::Request,
};

/// Of all contents that are kept until all are there.
const MAX_KEPT: usize = 16 * 1024 * 1024;
/// More than any rule looks at. This is how to say that a file is too much.
const TOO_MUCH: usize = deps::MAX_BYTES + 1;

struct One {
    path: Vec<u8>,
    before: Option<Vec<u8>>,
    after: After,
}

enum After {
    Gone,
    Is(Vec<u8>),
    /// Not kept, or not read.
    TooMuch,
}

/// The contents of one commit, as far as they matter.
#[derive(Default)]
pub struct Looked {
    all: Vec<One>,
    kept: usize,
    /// Each deleted path, with how many files that is.
    deleted: Vec<(Vec<u8>, u32)>,
}

/// As the rules see it.
fn in_sandbox(item: &Item) -> Vec<u8> {
    [PROJECT.as_bytes(), b"/", item.path.as_os_str().as_bytes()].concat()
}

/// Whether `packages` needs to see it. Also what is deleted.
pub fn about_packages(item: &Item) -> bool {
    item.path.to_str().is_some_and(deps::reads)
}

pub fn packages(item: &Item, both: Option<&Both>) -> Packages {
    let Some(path) = item.path.to_str() else {
        return Packages::Unknown("its name is not text".into());
    };
    if !deps::reads(path) {
        return Packages::None;
    }
    match (&item.to, both) {
        (To::Directory { .. }, None) => Packages::None,
        (To::File { .. } | To::Gone, Some(both)) if both.complete => {
            deps::compare(path, both.before.as_deref(), both.after.as_deref())
        }
        (To::Gone, None) if item.was_directory() => Packages::None,
        (To::Link { .. }, _) => Packages::Unknown("it is a link".into()),
        _ => Packages::Unknown("the file is too large".into()),
    }
}

impl Looked {
    pub fn add(&mut self, item: &Item, both: Option<Both>) {
        let path = in_sandbox(item);
        let was = item.before.map(|b| b.kind);
        if item.to == To::Gone && was != Some(FileType::Directory) {
            self.deleted.push((path.clone(), 1));
        }
        let Some(both) = both else {
            return;
        };
        let classes = Classes::of(&path);
        // The rules do not look into these either.
        let skipped = classes.has(PathClass::Output) || classes.has(PathClass::Git);
        let size = [&both.before, &both.after].into_iter().flatten();
        let size = size.fold(0_usize, |n, raw| n.saturating_add(raw.len()));
        let kept = self.kept.saturating_add(size);
        let gone = !matches!(item.to, To::File { .. });
        let (before, after) = if gone && both.complete && kept <= MAX_KEPT {
            (both.before, After::Gone)
        } else if gone {
            (None, After::Gone)
        } else {
            match both.after {
                Some(raw) if both.complete && !skipped && kept <= MAX_KEPT => {
                    (both.before, After::Is(raw))
                }
                _ => (None, After::TooMuch),
            }
        };
        if before.is_some() || matches!(after, After::Is(_)) {
            self.kept = kept;
        }
        self.all.push(One {
            path,
            before,
            after,
        });
    }

    /// How many files are deleted that matter, and what is in the contents.
    pub fn whole(&self, changed: u32) -> Result<(u32, Option<IbacRecord>), RunError> {
        let much = vec![0; TOO_MUCH];
        let changes: Vec<_> = (self.all.iter())
            .map(|one| Change {
                path: &one.path,
                unusual: false,
                before: one.before.as_deref(),
                after: match &one.after {
                    After::Gone => None,
                    After::Is(raw) => Some(raw),
                    After::TooMuch => Some(&much),
                },
            })
            .collect();
        let diff = Diff::of(&changes).map_err(|_| RunError::Unexpected)?;
        let deleted = self.deleted.iter().map(|(p, n)| (p.as_slice(), *n));
        let Request::Whole { deleted, diff, .. } = Request::whole(changed, deleted, diff.as_ref())
        else {
            return Err(RunError::Unexpected);
        };
        Ok((deleted, diff.as_ref().map(record).transpose()?))
    }
}

/// For the daemon.
pub fn record(what: &impl serde::Serialize) -> Result<IbacRecord, RunError> {
    let value = serde_json::to_value(what).map_err(|_| RunError::Unexpected)?;
    IbacRecord::new(value).ok_or(RunError::Unexpected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, size: usize) -> (Item, Both) {
        let item = Item {
            path: path.into(),
            to: To::File {
                mode: 0o644,
                size: size as u64,
                hash: [0; 32],
            },
            before: None,
            copied: false,
            stripped: false,
        };
        let both = Both {
            before: None,
            after: Some(vec![b'a'; size]),
            complete: true,
        };
        (item, both)
    }

    fn signs(looked: &Looked) -> String {
        looked.whole(1).unwrap().1.unwrap().get().to_string()
    }

    /// CMT-07: what nobody has looked at is said, whoever fills the space before it.
    #[test]
    fn ir10_too_much_is_not_left_out() {
        let mut looked = Looked::default();
        let (item, both) = file("src/a.txt", 100);
        looked.add(&item, Some(both));
        assert!(!signs(&looked).contains("unread"), "{}", signs(&looked));
        // One that could not be read.
        let (item, mut both) = file("src/b.txt", 100);
        (both.after, both.complete) = (None, false);
        looked.add(&item, Some(both));
        assert!(signs(&looked).contains("src/b.txt"), "{}", signs(&looked));
        let mut looked = Looked::default();
        for n in 0..5 {
            let (item, both) = file(&format!("src/{n}.txt"), 5 << 20);
            looked.add(&item, Some(both));
        }
        assert!(looked.kept <= MAX_KEPT);
        assert!(signs(&looked).contains("src/4.txt"), "{}", signs(&looked));
    }

    #[test]
    fn ir10_packages() {
        let (item, mut both) = file("web/package.json", 0);
        both.after = Some(br#"{"dependencies": {"left-pad": "1.3.0"}}"#.to_vec());
        let words = packages(&item, Some(&both)).words();
        assert!(words[0].starts_with("new left-pad 1.3.0"), "{words:?}");
        both.complete = false;
        assert!(matches!(packages(&item, Some(&both)), Packages::Unknown(_)));
        let (mut item, _) = file("package.json", 0);
        item.to = To::Link {
            target: b"/etc/x".to_vec(),
        };
        assert!(matches!(packages(&item, None), Packages::Unknown(_)));
        let (item, both) = file("src/a.rs", 5);
        assert_eq!(packages(&item, Some(&both)), Packages::None);
    }
}
