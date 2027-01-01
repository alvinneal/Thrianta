//! CMT-02, CMT-09: random work in a real overlay. The list of changes has exactly what differs
//! after it, a commit makes the project what the agent saw, and one that fails at its last
//! step leaves the project as it was.
//!
//! By anorak1709, from pull request 2. Needs the right to mount, so it runs here.

use rustix::{
    fs::{FileType, XattrFlags, setxattr},
    mount::{MountFlags, UnmountFlags, mount, unmount},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs::{self, File},
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
};
use thrianta_commit::{
    apply::apply,
    diff::Trees,
    project::{Now, Since, compare},
    set::{Choice, Item, Limits, To, collect},
    tree::{self, Entry},
};
use thrianta_common::id::SandboxId;
use thrianta_sys as sys;

pub const TESTS: &[(&str, fn())] = &[(
    "cmt02_cmt09_random_work_in_a_real_overlay",
    random_work_in_a_real_overlay,
)];

const ROUNDS: u32 = 300;
const NAMES: [&str; 4] = ["a", "b", "c", "d"];

type All = BTreeMap<PathBuf, (FileType, u32, Vec<u8>)>;

/// With the permissions and the content of files.
fn all_of(top: &Path) -> All {
    let mut all = BTreeMap::new();
    let add = |e: &Entry<'_>| {
        let (mode, content) = match e.kind() {
            FileType::Symlink => (0, e.link_target()?.into_encoded_bytes()),
            FileType::RegularFile => (e.stat.st_mode & 0o777, fs::read(top.join(e.path))?),
            _ => (0, Vec::new()),
        };
        all.insert(e.path.to_owned(), (e.kind(), mode, content));
        Ok(true)
    };
    let dir = sys::open_trusted_dir(top).unwrap();
    tree::walk(&dir, add, |_, e| Err(e)).unwrap();
    all
}

fn random_work_in_a_real_overlay() {
    // Not a tmpfs: on Linux 6.1 it has no attributes of users, which this overlay needs.
    let base = Path::new("/run/t/ext4/overlay");
    fs::create_dir_all(base).unwrap();
    // The generator of Numerical Recipes: the same numbers each time.
    let mut seed: u32 = 1;
    let mut random = move |n: u32| {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (seed >> 16) % n
    };
    let mut kinds = HashSet::new();
    let mut undone = 0;
    for round in 0..ROUNDS {
        let top = base.join(round.to_string());
        for d in ["lower", "upper", "work", "merged"] {
            fs::create_dir_all(top.join(d)).unwrap();
        }
        let mut work = |top: &Path, steps, choice: &[u32]| {
            for _ in 0..steps {
                let mut path = || {
                    let parts = 0..=random(4);
                    let names = parts.map(|_| NAMES[random(4) as usize]);
                    top.join(names.collect::<PathBuf>())
                };
                let (p, q) = (path(), path());
                let content = "x".repeat(random(3) as usize);
                // Much of it is impossible, such as a file inside of a file.
                let _ = match choice[random(16) as usize % choice.len()] {
                    0 => {
                        fs::create_dir_all(p.parent().unwrap()).and_then(|()| fs::write(p, content))
                    }
                    1 => fs::create_dir_all(p),
                    2 => symlink(NAMES[random(4) as usize], p),
                    3 => fs::remove_file(&p).or_else(|_| fs::remove_dir_all(&p)),
                    4 => fs::rename(p, q),
                    5 => fs::hard_link(p, q),
                    // Copied up, but the same.
                    6 => File::options().append(true).open(p).map(drop),
                    _ if p.is_file() => fs::set_permissions(p, PermissionsExt::from_mode(0o600)),
                    _ => Ok(()),
                };
            }
        };
        work(&top.join("lower"), 25, &[0, 0, 1, 2]);
        let part = |d: &str| top.join(d).display().to_string();
        let options = format!(
            "lowerdir={},upperdir={},workdir={},userxattr",
            part("lower"),
            part("upper"),
            part("work")
        );
        let options = std::ffi::CString::new(options).unwrap();
        let merged = top.join("merged");
        let flags = MountFlags::empty();
        mount("overlay", &merged, "overlay", flags, Some(&*options)).unwrap();
        work(&merged, 40, &[0, 1, 2, 3, 3, 4, 5, 6, 7]);
        let (before, after) = (all_of(&top.join("lower")), all_of(&merged));
        unmount(&merged, UnmountFlags::empty()).unwrap();
        let (seen, failed) = check(&top, &before, &after, round);
        kinds.extend(seen);
        undone += u32::from(failed);
        fs::remove_dir_all(top).unwrap();
    }
    println!("MEASURED {undone} of {ROUNDS} random commits were undone, too");
    assert_eq!(kinds.len(), 3, "new, changed and deleted: {kinds:?}");
    assert!(undone > ROUNDS / 3, "{undone}");
    // Marks that the kernel does not make for an agent, in a real upper directory.
    let top = base.join("marks");
    for d in ["lower", "upper/d"] {
        fs::create_dir_all(top.join(d)).unwrap();
    }
    let upper = top.join("upper/d");
    setxattr(&upper, "user.overlay.opaque", b"x", XattrFlags::empty()).unwrap();
    let open = |d: &str| sys::open_trusted_dir(&top.join(d)).unwrap();
    let (upper, lower) = (open("upper"), open("lower"));
    let trees = Trees {
        upper: &upper,
        lower: &lower,
    };
    assert!(
        collect(trees, &Choice::default(), LIMITS, 0)
            .unwrap()
            .is_err()
    );
    drop((upper, lower));
    fs::remove_dir_all(base).unwrap();
}

const LIMITS: Limits = Limits {
    files: 1000,
    bytes: 1 << 20,
};

/// Which kinds of changes there were, and whether an undo was tried.
fn check(top: &Path, before: &All, after: &All, round: u32) -> (HashSet<(bool, bool)>, bool) {
    let mut expected: Vec<_> = before
        .iter()
        .filter(|(p, _)| !after.contains_key(*p))
        .map(|(p, (was, ..))| (p.clone(), Some(*was), None))
        .collect();
    for (p, now) in after {
        let old = before.get(p);
        if old != Some(now) {
            expected.push((p.clone(), old.map(|o| o.0), Some(now.0)));
        }
    }
    expected.sort_by(|a, b| a.0.cmp(&b.0));

    let project = top.join("project");
    let mut copied = Command::new("cp");
    copied.arg("-a").arg(top.join("lower")).arg(&project);
    assert!(copied.status().unwrap().success());
    let open = |d: &str| sys::open_trusted_dir(&top.join(d)).unwrap();
    let (upper, lower, at) = (open("upper"), open("lower"), open("project"));
    let trees = Trees {
        upper: &upper,
        lower: &lower,
    };
    let set = collect(trees, &Choice::default(), LIMITS, 0)
        .unwrap()
        .unwrap();
    let mut kinds = HashSet::new();
    let list: Vec<_> = (set.items.iter())
        .map(|i| {
            let now = match i.to {
                To::File { .. } => Some(FileType::RegularFile),
                To::Directory { .. } => Some(FileType::Directory),
                To::Link { .. } => Some(FileType::Symlink),
                To::Gone => None,
            };
            kinds.insert((i.before.is_some(), now.is_some()));
            (i.path.clone(), i.before.map(|b| b.kind), now)
        })
        .collect();
    assert_eq!(list, expected, "round {round}");

    let none = BTreeSet::new();
    let now = compare(&at, trees, Since::Copy, &none, &set).unwrap();
    let id = SandboxId::from_random_bytes([5; 16]);
    let nothing = HashSet::new();
    // Removing is the last step. This one is about a file that was never compared.
    let same = |p: &&PathBuf| {
        let file = before.get(*p).is_some_and(|b| b.0 != FileType::Directory);
        file && before.get(*p) == after.get(*p)
    };
    let there = before.keys().find(same).filter(|_| !set.items.is_empty());
    if let Some(there) = there {
        let (mut wrong, mut wrong_now) = (set.clone(), now.clone());
        wrong.items.push(Item {
            path: there.clone(),
            to: To::Gone,
            before: None,
            copied: false,
            stripped: false,
        });
        wrong_now.push(Now::Same(None));
        let failed = apply(id, &at, &upper, &wrong, &wrong_now, &nothing).unwrap_err();
        assert!(failed.left.is_empty(), "round {round}: {failed:?}");
        assert_eq!(&all_of(&project), before, "round {round}");
    }
    let done = apply(id, &at, &upper, &set, &now, &nothing).unwrap();
    assert!(
        done.leftovers.is_empty() && done.kept.is_empty(),
        "{done:?}"
    );
    assert_eq!(&all_of(&project), after, "round {round}");
    (kinds, there.is_some())
}
