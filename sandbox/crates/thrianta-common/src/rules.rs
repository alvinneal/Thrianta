//! The rules of a grant for files and programs, in the form that the kernel
//! holds (`thrianta-bpf/bpf/state.h`; change both together).
//!
//! For files, a tree of names, from the top of the project's file system down. The kernel
//! goes from the top towards a file, name by name, for as long as the tree has
//! the next one, and collects the marks on the way (BPF-16). Names are compared
//! in full, so nothing else can pass for a rule.

use crate::grant::{MAX_RULE_DEPTH, MAX_RULE_NAME, SandboxPath};
use std::collections::BTreeMap;

/// Which rule marks a name. The first two of each pair: only that name, or also
/// everything in it.
pub mod mark {
    pub const READ: u32 = 1;
    pub const READ_ALL: u32 = 1 << 1;
    pub const WRITE: u32 = 1 << 2;
    pub const WRITE_ALL: u32 = 1 << 3;
    /// These count for everything in it, however they were written.
    pub const ASK: u32 = 1 << 4;
    pub const READ_ONLY: u32 = 1 << 5;
    pub const DENY: u32 = 1 << 6;
    /// Something below has an `ask` rule, or one that refuses.
    pub const ABOVE_ASK: u32 = 1 << 7;
    pub const ABOVE_REFUSAL: u32 = 1 << 8;
    /// On the top only: everything may be read, so the kernel need not look.
    pub const OPEN: u32 = 1 << 9;
    /// POL-08: turns "allowed" into "ask", and changes no other answer.
    pub const ADDED_ASK: u32 = 1 << 10;
    /// DMN-13: the yes is for moving a directory, with all that is in it.
    pub const APPROVED_TREE: u32 = 1 << 11;
    /// From here up, the number of the user's yes to changes of this very name.
    pub const APPROVAL_SHIFT: u32 = 16;
    /// Marks that a file gets from the directories it is in.
    pub const INHERITED: u32 = READ_ALL | WRITE_ALL | ASK | READ_ONLY | DENY | ADDED_ASK;
}

/// Room for a name in a key, with at least one zero after it.
pub const NAME_ROOM: usize = MAX_RULE_NAME + 1;
pub const KEY_SIZE: usize = 4 + NAME_ROOM;
pub const VALUE_SIZE: usize = 8;

pub type Entry = ([u8; KEY_SIZE], [u8; VALUE_SIZE]);

/// The directory of the tree, which it does not have, where programs are.
const PROGRAMS: u32 = u32::MAX;

/// Where the way starts. Its own marks are stored under the empty name, which
/// no file has.
const TOP: u32 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Node {
    id: u32,
    marks: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRules {
    /// By the directory it is in, and its name.
    nodes: BTreeMap<(u32, Vec<u8>), Node>,
}

impl Default for FileRules {
    fn default() -> Self {
        let top = Node { id: TOP, marks: 0 };
        Self {
            nodes: [((TOP, Vec::new()), top)].into(),
        }
    }
}

impl FileRules {
    /// Marks the place of a rule, and with `above` every directory on the way.
    /// `false` for a rule that the kernel could not find: one outside of the
    /// project, or too deep. A grant with such a rule does not parse.
    #[must_use]
    pub fn add(&mut self, rule: &SandboxPath, marks: u32, above: u32) -> bool {
        let Some(names) = rule.below_project() else {
            return false;
        };
        let names: Vec<_> = names.map(str::as_bytes).collect();
        match self.place(&names, above) {
            Some(node) => node.marks |= marks,
            None => return false,
        }
        true
    }

    /// DMN-13: the user said yes to changes of the place that `names` lead to, and not of
    /// what is in it, unless it is a `tree`: a directory that may be moved with all of it.
    /// The map of approvals says until when. A later yes takes the place of the one before.
    /// `false` if the kernel could not find it.
    #[must_use]
    pub fn approve<'a>(
        &mut self,
        names: impl IntoIterator<Item = &'a [u8]>,
        number: u16,
        tree: bool,
    ) -> bool {
        let names: Vec<_> = names.into_iter().collect();
        // The project itself is no file that somebody asks to change.
        if names.is_empty() {
            return false;
        }
        match self.place(&names, 0) {
            Some(node) => {
                let marks = node.marks & (mark::APPROVED_TREE - 1);
                let tree = if tree { mark::APPROVED_TREE } else { 0 };
                node.marks = marks | tree | u32::from(number) << mark::APPROVAL_SHIFT;
            }
            None => return false,
        }
        true
    }

    /// The node that `names` lead to, made if it is missing. Every directory on the way
    /// gets the marks `above`.
    fn place(&mut self, names: &[&[u8]], above: u32) -> Option<&mut Node> {
        let findable = |n: &&[u8]| !n.is_empty() && n.len() < NAME_ROOM && !n.contains(&0);
        if names.len() > MAX_RULE_DEPTH || !names.iter().all(findable) {
            return None;
        }
        let mut at = (TOP, Vec::new());
        for name in names {
            let next = u32::try_from(self.nodes.len()).unwrap_or(u32::MAX);
            let directory = self.nodes.get_mut(&at)?;
            directory.marks |= above;
            at = (directory.id, name.to_vec());
            let new = Node { id: next, marks: 0 };
            self.nodes.entry(at.clone()).or_insert(new);
        }
        self.nodes.get_mut(&at)
    }

    /// What the kernel finds out about a file. `names` lead to it from the top.
    pub fn marks<'a>(&self, names: impl IntoIterator<Item = &'a [u8]>) -> u32 {
        let own = |node: Option<&Node>| node.map_or(0, |n| n.marks);
        let mut last = self.nodes.get(&(TOP, Vec::new()));
        let mut inherited = 0;
        for name in names {
            inherited |= own(last) & mark::INHERITED;
            last = last.and_then(|n| self.nodes.get(&(n.id, name.to_vec())));
        }
        inherited | own(last)
    }

    /// Keys and values for the kernel's map.
    pub fn entries(&self) -> impl ExactSizeIterator<Item = Entry> {
        let closed = self.nodes.values().any(|n| n.marks & mark::DENY != 0);
        self.nodes.iter().map(move |((directory, name), node)| {
            let open = name.is_empty() && node.marks & mark::READ_ALL != 0 && !closed;
            let marks = node.marks | if open { mark::OPEN } else { 0 };
            entry(*directory, name, [node.id, marks])
        })
    }
}

fn entry(directory: u32, name: &[u8], node: [u32; 2]) -> Entry {
    let (mut key, mut value) = ([0; KEY_SIZE], [0; VALUE_SIZE]);
    let text = directory.to_ne_bytes().into_iter();
    for (to, from) in key.iter_mut().zip(text.chain(name.iter().copied())) {
        *to = from;
    }
    let text = node.into_iter().flat_map(u32::to_ne_bytes);
    for (to, from) in value.iter_mut().zip(text) {
        *to = from;
    }
    (key, value)
}

/// Which programs may be started (BPF-09).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramRules {
    Any,
    Only {
        /// Device and inode number, as the kernel has them, and whether the program
        /// may make code in memory (BPF-24).
        files: BTreeMap<(u32, u64), bool>,
        /// Also what lies where the agent can write.
        writable: bool,
    },
}

impl ProgramRules {
    /// Keys and values for the same map. The first says which others count.
    #[must_use]
    pub fn entries(&self) -> Vec<Entry> {
        const ANY: u32 = 1;
        const WRITABLE: u32 = 1 << 1;
        const JIT: u32 = 1;
        let (marks, files) = match self {
            Self::Any => (ANY, None),
            Self::Only { files, writable } => (if *writable { WRITABLE } else { 0 }, Some(files)),
        };
        let listed = files.into_iter().flatten().map(|((device, inode), jit)| {
            let name = [&device.to_ne_bytes()[..], &inode.to_ne_bytes()].concat();
            entry(PROGRAMS, &name, [0, if *jit { JIT } else { 0 }])
        });
        [entry(PROGRAMS, b"", [0, marks])]
            .into_iter()
            .chain(listed)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{mark::*, *};

    fn rule(s: &str) -> SandboxPath {
        SandboxPath::try_from(s.to_owned()).unwrap()
    }

    #[test]
    fn bpf18_marks_are_found_by_whole_names() {
        let mut rules = FileRules::default();
        assert!(rules.add(&rule("/workspace/"), READ_ALL, 0));
        assert!(rules.add(&rule("/workspace/a/b"), WRITE, 0));
        assert!(rules.add(&rule("/workspace/a/b/c/"), DENY, ABOVE_REFUSAL));
        let marks = |path: &str| {
            let names = path.split('/').filter(|n| !n.is_empty());
            rules.marks(names.map(str::as_bytes))
        };
        assert_eq!(marks(""), READ_ALL | ABOVE_REFUSAL);
        assert_eq!(marks("a"), READ_ALL | ABOVE_REFUSAL);
        assert_eq!(marks("a/b"), READ_ALL | WRITE | ABOVE_REFUSAL);
        assert_eq!(marks("a/b/c"), READ_ALL | DENY);
        // Neither the mark for one name nor "above" is inherited.
        assert_eq!(marks("a/b/c/d/e"), READ_ALL | DENY);
        assert_eq!(marks("a/b/x"), READ_ALL);
        for other in ["ab", "a/bb", "b", "a/x/b/c", "x/a/b/c"] {
            assert_eq!(marks(other), READ_ALL, "{other}");
        }
    }

    #[test]
    fn bpf18_rules_that_the_kernel_would_not_find_are_refused() {
        let mut rules = FileRules::default();
        for bad in ["/", "/tmp/a", "/workspacex", "/home/agent/"] {
            assert!(!rules.add(&rule(bad), DENY, 0), "{bad}");
        }
        let deep = |n: usize| rule(&format!("/workspace{}", "/a".repeat(n)));
        assert!(rules.add(&deep(32), DENY, 0) && !rules.add(&deep(33), DENY, 0));
        let long = |n: usize| rule(&format!("/workspace/{}", "a".repeat(n)));
        assert!(rules.add(&long(127), DENY, 0) && !rules.add(&long(128), DENY, 0));
    }

    #[test]
    fn dmn13_a_yes_is_for_one_name() {
        let mut rules = FileRules::default();
        assert!(rules.add(&rule("/workspace/a/"), ASK, ABOVE_ASK));
        fn names(path: &str) -> impl Iterator<Item = &[u8]> {
            path.split('/').map(str::as_bytes)
        }
        let before = rules.clone();
        assert!(
            rules.approve(names("a/b"), 7, true) && rules.approve(names("a/b/c"), u16::MAX, false)
        );
        let yes = |rules: &FileRules, path| rules.marks(names(path)) >> APPROVAL_SHIFT;
        for (path, number) in [
            ("a", 0),
            ("a/b", 7),
            ("a/b/c", 0xffff),
            ("a/b/d", 0),
            ("a/c", 0),
        ] {
            assert_eq!(yes(&rules, path), number, "{path}");
            let tree = |r: &FileRules| r.marks(names(path)) & APPROVED_TREE != 0;
            assert_eq!(
                (tree(&rules), tree(&before)),
                (path == "a/b", false),
                "{path}"
            );
            let low = |r: &FileRules| r.marks(names(path)) & (APPROVED_TREE - 1);
            assert_eq!(low(&rules), low(&before), "{path}");
        }
        assert!(rules.approve(names("a/b"), 8, false));
        assert_eq!((yes(&rules, "a/b"), yes(&rules, "a/b/c")), (8, 0xffff));
        assert_eq!(rules.marks(names("a/b")) & APPROVED_TREE, 0);
        // Any name that a file can have, and nothing else.
        assert!(rules.approve([&b"\xff\n[x]*"[..]], 1, false));
        let long = [b'a'; 128];
        for bad in [
            &[][..],
            &[&b""[..]],
            &[&long[..]],
            &[&b"a\0b"[..]],
            &[&b"a"[..]; 33],
        ] {
            assert!(!rules.approve(bad.iter().copied(), 1, true), "{bad:?}");
        }
    }

    #[test]
    fn bpf09_layout_of_the_programs() {
        let any = ProgramRules::Any.entries();
        assert_eq!((any.len(), &any[0].1[4..]), (1, &1u32.to_ne_bytes()[..]));
        let only = |writable| ProgramRules::Only {
            files: [
                ((0x0102_0304, 0x0506_0708_090a_0b0c), false),
                ((0x0102_0305, 1), true),
            ]
            .into(),
            writable,
        };
        let entries = only(false).entries();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].0[..8], [255, 255, 255, 255, 0, 0, 0, 0]);
        assert_eq!(entries[0].1, [0; VALUE_SIZE]);
        let key = entries[1].0;
        assert_eq!(key[..4], [255; 4]);
        assert_eq!(key[4..8], 0x0102_0304u32.to_ne_bytes());
        assert_eq!(key[8..16], 0x0506_0708_090a_0b0cu64.to_ne_bytes());
        assert_eq!(key[16..], [0; KEY_SIZE - 16]);
        assert_eq!(entries[1].1, [0; VALUE_SIZE]);
        assert_eq!(entries[2].1[4..], 1u32.to_ne_bytes());
        assert_eq!(only(true).entries()[0].1[4..], 2u32.to_ne_bytes());
    }

    #[test]
    fn bpf18_layout_of_the_entries() {
        let mut rules = FileRules::default();
        assert!(rules.add(&rule("/workspace/ab"), DENY, ABOVE_REFUSAL));
        assert!(rules.add(&rule("/workspace/"), READ_ALL, 0));
        let entries: Vec<_> = rules.entries().collect();
        assert_eq!(entries.len(), 2);
        let (key, value) = entries[0];
        assert_eq!(key, [0; KEY_SIZE]);
        assert_eq!(value[..4], [0; 4]);
        assert_eq!(value[4..], (READ_ALL | ABOVE_REFUSAL).to_ne_bytes());
        let (key, value) = entries[1];
        assert_eq!(key[..8], *b"\0\0\0\0ab\0\0");
        assert_eq!(value[..4], 1u32.to_ne_bytes());
        assert_eq!(value[4..], DENY.to_ne_bytes());

        // Without `deny`, the kernel can let all reading pass at once.
        let mut rules = FileRules::default();
        assert!(rules.add(&rule("/workspace/a/"), READ_ALL, 0));
        assert!(!rules.entries().any(|(_, v)| v[5] != 0));
        assert!(rules.add(&rule("/workspace/"), READ_ALL, 0));
        let (_, value) = rules.entries().next().unwrap();
        assert_eq!(value[4..], (READ_ALL | OPEN).to_ne_bytes());
    }
}
