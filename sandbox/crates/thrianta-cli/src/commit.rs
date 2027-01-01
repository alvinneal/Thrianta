//! `commit`, `discard`, and `diff` with a path: what the agent changed, shown to the user, and
//! the user's answer (CMT-10).
//!
//! What is shown is what is applied: the changes were read as a whole before, and any that
//! is not the same any more stops the commit.

use crate::{asks::read_word, print};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fmt::Write as _,
    io::{IsTerminal as _, stdin, stdout},
    os::unix::ffi::OsStrExt as _,
    path::{Component, Path, PathBuf},
    process::ExitCode,
};
use thrianta_common::{
    escape::{escape, escape_str},
    grant::PROJECT,
    id::SandboxId,
    ipc::Reviewed,
    request::Verdict,
};
use thrianta_ibac::deps::Packages;
use thrianta_run::{Choice, Facts, Failed, Item, Problem, Refusal, Review, Set, To};

/// The kernel's limit, with room for escapes.
const MAX_PATH: usize = 16 * 1024;
/// Changes in the list. All that need an answer are shown in any case.
const MAX_LISTED: usize = 100;
/// Lines of one file, and of all together.
const MAX_LINES: usize = 60;
const MAX_ALL_LINES: usize = 600;
/// Of one file that `diff` is asked about.
const MAX_DIFF: usize = 5000;

/// Gives the changed lines of a file, at most so many, and how many more there are.
type Lines<'a> = &'a dyn Fn(&Item, usize) -> std::io::Result<(String, usize)>;

#[derive(Debug, PartialEq, Eq)]
pub struct CommitArgs {
    id: SandboxId,
    only: Vec<PathBuf>,
    yes: bool,
}

/// `ID [PATH…] [--yes]`. After `--`, everything is a path.
pub fn commit_args(args: &[OsString]) -> Result<CommitArgs, String> {
    let (id, rest) = args.split_first().ok_or("name a sandbox")?;
    let id = id.to_str().and_then(|s| s.parse().ok());
    let mut parsed = CommitArgs {
        id: id.ok_or("that is not a sandbox id")?,
        only: Vec::new(),
        yes: false,
    };
    let mut names = false;
    for a in rest {
        match a.to_str() {
            Some("--") if !names => names = true,
            Some("--yes") if !names => parsed.yes = true,
            Some(o) if !names && o.starts_with('-') => {
                return Err(format!("there is no option {o}"));
            }
            _ => parsed.only.push(below(Path::new(a))?),
        }
    }
    Ok(parsed)
}

/// Relative to the project, also if it is named as the agent sees it.
pub fn below(path: &Path) -> Result<PathBuf, String> {
    let inside = path.strip_prefix(PROJECT).unwrap_or(path);
    let mut out = PathBuf::new();
    for c in inside.components() {
        match c {
            Component::Normal(name) => out.push(name),
            Component::CurDir => {}
            _ => return Err("name a place in the project, by its path from the top of it".into()),
        }
    }
    if out.as_os_str().is_empty() {
        return Err("name a place in the project, by its path from the top of it".into());
    }
    Ok(out)
}

fn name(path: &Path) -> String {
    escape(path.as_os_str().as_bytes(), MAX_PATH)
}

pub fn commit(args: &CommitArgs) -> Result<ExitCode, String> {
    let interactive = stdin().is_terminal() && stdout().is_terminal();
    let mut choice = Choice {
        only: args.only.clone(),
        ..Choice::default()
    };
    loop {
        let review = match thrianta_run::review(args.id, choice.clone()) {
            Err(e) => return Err(e.to_string()),
            Ok(Err(refusal)) => {
                print(&refused(&refusal));
                return Err("nothing was applied".into());
            }
            Ok(Ok(review)) => review,
        };
        if review.set.items.is_empty() {
            return Err(nothing(&review.set, args.id));
        }
        print(&show(&review, &|item, max| review.lines(item, max)));
        let open = questions(&review);
        if args.yes && open > 0 {
            decline(review);
            return Err(format!(
                "nothing was applied: {open} of the changes need your answer. Run this without --yes"
            ));
        }
        if args.yes {
            return apply(review);
        }
        if !interactive {
            decline(review);
            return Err(
                "nothing was applied: this needs your answer in a terminal, or --yes".into(),
            );
        }
        let git = !choice.without_git && some_are_git(&review.set);
        print(&choices(git, open));
        let word = read_word(|w| parse(w, git), "yes, no or files")?;
        match word {
            Some(Answer::Yes) => return apply(review),
            Some(Answer::Files) => {
                // Shown again: it is another set of changes.
                choice.without_git = true;
            }
            None | Some(Answer::No) => {
                decline(review);
                eprintln!(
                    "thrianta-sandbox: nothing was applied. The changes stay until you say\n\
                     \x20   thrianta-sandbox discard {}",
                    args.id
                );
                return Ok(ExitCode::FAILURE);
            }
        }
    }
}

/// CMT-09: said on the way to what the user wants now.
pub fn finish_interrupted() {
    let all = match thrianta_run::finish_interrupted(None) {
        Ok(all) => all,
        // The command itself runs into the same, and says it.
        Err(_) => return,
    };
    for half in all {
        let project = escape(&half.project.0, MAX_PATH);
        let id = half.id;
        match half.result {
            Ok(n) => eprintln!(
                "thrianta-sandbox: a commit of sandbox {id} was interrupted. It is complete now: \
                 {n} changes in {project}"
            ),
            Err(why) => eprintln!(
                "thrianta-sandbox: a commit of sandbox {id} was interrupted, and cannot be completed: \
                 {}.\nPerhaps only a part of it is in {project}. To try again:\n\
                 \x20   thrianta-sandbox commit {id}",
                escape_str(&why)
            ),
        }
        say_kept(&half.kept);
    }
}

fn decline(review: Review) {
    if let Err(e) = review.decline() {
        eprintln!("thrianta-sandbox: {}", escape_str(&e.to_string()));
    }
}

fn apply(review: Review) -> Result<ExitCode, String> {
    match review.apply().map_err(|e| e.to_string())? {
        Ok(done) => {
            let already = match done.already {
                0 => String::new(),
                n => format!(", {n} were there already"),
            };
            print(&format!("{} changes applied{already}\n", done.changed));
            for path in &done.leftovers {
                eprintln!(
                    "thrianta-sandbox: this old file could not be removed: {}",
                    name(path)
                );
            }
            say_kept(&done.kept);
            Ok(ExitCode::SUCCESS)
        }
        Err(failed) => {
            say_kept(&failed.kept);
            Err(describe_failure(&failed))
        }
    }
}

fn say_kept(kept: &[PathBuf]) {
    for path in kept {
        eprintln!(
            "thrianta-sandbox: a file was saved while the changes were applied. That version is \
             kept in the project as {}",
            name(path)
        );
    }
}

fn describe_failure(f: &Failed) -> String {
    let mut out = format!("nothing was applied: {}: {}", name(&f.path), f.why);
    if !f.left.is_empty() {
        out = format!(
            "it failed at {}: {}. Most was undone again, but not this:",
            name(&f.path),
            f.why
        );
        for (path, why) in &f.left {
            let _ = write!(out, " {} ({why})", name(path));
        }
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Yes,
    Files,
    No,
}

/// SEC-15: a whole word, and no default.
fn parse(line: &str, git: bool) -> Option<Answer> {
    match line {
        "yes" => Some(Answer::Yes),
        "files" if git => Some(Answer::Files),
        "no" => Some(Answer::No),
        _ => None,
    }
}

fn choices(git: bool, open: usize) -> String {
    let all = if open == 0 {
        ""
    } else {
        ", also what is marked with a !"
    };
    let mut out = format!("\n  yes    apply all of it{all}\n");
    if git {
        out.push_str("  files  leave out what the agent changed in .git, and ask again\n");
    }
    out.push_str("  no     apply nothing\n");
    out
}

fn is_git(item: &Item) -> bool {
    item.path.starts_with(".git")
}

fn some_are_git(set: &Set) -> bool {
    set.items.iter().any(is_git) && !set.items.iter().all(is_git)
}

/// How many things the user has to say yes to, besides the whole.
fn questions(r: &Review) -> usize {
    let each = r.facts.iter().filter(|f| f.needs_answer()).count();
    let whole = usize::from(r.whole.verdict != Verdict::Allow);
    let all = each.saturating_add(whole);
    // IR-10: what is outside of the task's scope is only listed. This is the only stop for it,
    // also with --yes.
    let noted = &r.whole.noted;
    let more = !noted.outside.is_empty() || noted.look && all == 0;
    all.saturating_add(usize::from(more))
}

fn nothing(set: &Set, id: SandboxId) -> String {
    let mut out = String::from("there is nothing to apply");
    if !set.left_out.is_empty() {
        let _ = write!(out, ".\n{}", left_out(set, id));
    }
    out
}

/// CMT-02 to CMT-08: why nothing can be applied, and what to do.
fn refused(refusal: &Refusal) -> String {
    let list = |all: &[Problem]| {
        all.iter().fold(String::new(), |mut out, p| {
            let gap = if p.path.as_os_str().is_empty() {
                ""
            } else {
                " "
            };
            let _ = writeln!(out, "  {}{gap}{}", name(&p.path), escape_str(&p.why));
            out
        })
    };
    match refusal {
        Refusal::Changes(all) => format!(
            "These changes cannot be applied, so none is:\n{}\
             A part of the changes can be applied by its path: thrianta-sandbox commit ID PATH\n",
            list(all)
        ),
        Refusal::Conflicts(all) => format!(
            "The project is not what the agent started from. So nothing is overwritten:\n{}\
             Compare them, and copy what you need by hand, or apply other parts by their path:\n\
             \x20   thrianta-sandbox commit ID PATH\n",
            list(all)
        ),
        Refusal::Rules(all) => {
            let mut out = String::from("The grant does not allow these changes:\n");
            for (path, r) in all {
                let path = if path.as_os_str().is_empty() {
                    "all of it together".into()
                } else {
                    name(path)
                };
                let _ = writeln!(out, "  {path}  {}", reason(r));
            }
            out
        }
    }
}

pub fn reason(r: &Reviewed) -> String {
    let rules: Vec<_> = r.rules.iter().map(|r| escape_str(r)).collect();
    let gap = if r.explanation.is_empty() { "" } else { ": " };
    format!("[{}]{gap}{}", rules.join(", "), escape_str(&r.explanation))
}

/// Git's own data, which says little by its names. Hooks, settings and everything unusual are
/// not among it.
fn is_plain_git(path: &Path) -> bool {
    let mut names = path.iter().map(std::ffi::OsStr::as_bytes);
    if names.next() != Some(b".git") {
        return false;
    }
    let rest: Vec<_> = names.collect();
    let hex = |n: &[u8], len| n.len() == len && n.iter().all(u8::is_ascii_hexdigit);
    match rest.as_slice() {
        [b"index" | b"HEAD" | b"ORIG_HEAD" | b"COMMIT_EDITMSG" | b"packed-refs"] => true,
        [b"refs" | b"logs", ..] | [b"objects"] | [b"objects", b"pack"] => true,
        [b"objects", dir] => hex(dir, 2),
        [b"objects", dir, file] if hex(dir, 2) => hex(file, 38) || hex(file, 62),
        [b"objects", b"pack", file] => file.starts_with(b"pack-"),
        _ => false,
    }
}

fn what(item: &Item) -> &'static str {
    match (&item.to, item.before) {
        (To::Gone, _) => "deleted",
        (_, None) => "added",
        _ => "changed",
    }
}

fn note(item: &Item) -> String {
    let mut out = match &item.to {
        To::Link { target } => format!("  -> {}", escape(target, MAX_PATH)),
        To::File { mode, .. } => match item.before {
            None if mode & 0o111 != 0 => "  (a program)".into(),
            Some(b) if b.mode & 0o777 != *mode => {
                format!("  (mode {:o}, was {:o})", mode, b.mode & 0o777)
            }
            _ => String::new(),
        },
        To::Directory { .. } | To::Gone => String::new(),
    };
    if item.stripped {
        out.push_str("  (without its setuid, setgid or sticky bit)");
    }
    out
}

fn left_out(set: &Set, id: SandboxId) -> String {
    let mut out =
        String::from("Left out, as tools can make these again. They go with the sandbox:\n");
    for (path, files) in set.left_out.iter().take(10) {
        let _ = writeln!(out, "  {}  {files} files", name(path));
    }
    if let more @ 1.. = set.left_out.len().saturating_sub(10) {
        let _ = writeln!(out, "  and {more} more");
    }
    let _ = writeln!(
        out,
        "To have one of them: thrianta-sandbox commit {id} PATH"
    );
    out
}

/// CMT-10
fn show(r: &Review, lines: Lines<'_>) -> String {
    let project = escape(&r.project.0, MAX_PATH);
    text(r.id, &project, &r.set, &r.facts, &r.whole, lines)
}

fn text(
    id: SandboxId,
    project: &str,
    set: &Set,
    facts: &[Facts],
    whole: &Reviewed,
    lines: Lines<'_>,
) -> String {
    let mut out = format!("Changes of sandbox {id}, for {project}:\n");
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    let mut plain: usize = 0;
    let mut listed: usize = 0;
    for (item, f) in set.items.iter().zip(facts) {
        let n = kinds.entry(what(item)).or_default();
        *n = n.saturating_add(1);
        if is_plain_git(&item.path) && f.secrets.is_empty() {
            plain = plain.saturating_add(1);
            continue;
        }
        listed = listed.saturating_add(1);
        if listed > MAX_LISTED && !f.needs_answer() {
            continue;
        }
        let mark = if f.needs_answer() { "!" } else { "" };
        let kind = format!("{}{mark}", what(item));
        let slash = if item.is_directory() { "/" } else { "" };
        let _ = writeln!(out, "  {kind:8} {}{slash}{}", name(&item.path), note(item));
    }
    if plain > 0 {
        let _ = writeln!(
            out,
            "  changed! .git  ({plain} files of git's own data: commits, branches, index)"
        );
    }
    if listed > MAX_LISTED {
        let _ = writeln!(out, "  … `thrianta-sandbox diff {id}` lists all");
    }
    let kinds: Vec<_> = kinds.iter().map(|(k, n)| format!("{n} {k}")).collect();
    let _ = writeln!(
        out,
        "Together: {}, {} KB",
        kinds.join(", "),
        set.bytes.div_ceil(1024)
    );
    if !set.left_out.is_empty() {
        out.push_str(&left_out(set, id));
    }
    let [new, other] = packages(set, facts);
    list_up(&mut out, "New packages", &new);
    list_up(&mut out, "Other changes of packages", &other);
    list_up(&mut out, "Also", &notes(set, facts, whole));
    if !whole.noted.outside.is_empty() {
        out.push('\n');
        for line in whole.noted.outside.lines() {
            let _ = writeln!(out, "{}", escape_str(line));
        }
    }
    attention(&mut out, id, set, facts, whole, lines);
    out
}

/// IR-10: new packages, and then other versions and the rest, each with its file.
pub fn packages(set: &Set, facts: &[Facts]) -> [Vec<String>; 2] {
    let (mut new, mut other) = (Vec::new(), Vec::new());
    for (item, f) in set.items.iter().zip(facts) {
        let of = match &f.packages {
            Packages::Known(c) => c.packages.iter().filter(|p| p.is_new()).count(),
            _ => 0,
        };
        // The new ones are the first (`Changed::packages`).
        for (n, words) in f.packages.words().iter().enumerate() {
            let line = format!("{}  ({})", escape_str(words), name(&item.path));
            if n < of { &mut new } else { &mut other }.push(line);
        }
    }
    [new, other]
}

/// What rules want to have said, and is no question.
pub fn notes(set: &Set, facts: &[Facts], whole: &Reviewed) -> Vec<String> {
    let each = set.items.iter().zip(facts);
    let each = each.flat_map(|(item, f)| {
        let of = |n: &String| format!("{}: {}", name(&item.path), escape_str(n));
        // Those are listed with their files below.
        let outside = |n: &&String| !whole.noted.outside.contains(n.as_str());
        let notes = f.reviewed.noted.notes.iter().filter(outside);
        notes.map(of).collect::<Vec<_>>()
    });
    let whole = whole.noted.notes.iter().map(|n| escape_str(n));
    each.chain(whole).collect()
}

fn list_up(out: &mut String, title: &str, all: &[String]) {
    if all.is_empty() {
        return;
    }
    let _ = writeln!(out, "\n{title} ({}):", all.len());
    for line in all.iter().take(MAX_LISTED) {
        let _ = writeln!(out, "  {line}");
    }
    if let more @ 1.. = all.len().saturating_sub(MAX_LISTED) {
        let _ = writeln!(out, "  and {more} more");
    }
}

/// What needs an answer, with what is in it.
fn attention(
    out: &mut String,
    id: SandboxId,
    set: &Set,
    facts: &[Facts],
    whole: &Reviewed,
    lines: Lines<'_>,
) {
    let mut left = MAX_ALL_LINES;
    let mut first = true;
    for (item, f) in set.items.iter().zip(facts) {
        if !f.needs_answer() || (is_plain_git(&item.path) && f.secrets.is_empty()) {
            continue;
        }
        if std::mem::take(&mut first) {
            out.push_str("\nThese need your answer:\n");
        }
        let path = name(&item.path);
        if let Some(why) = &f.sensitive {
            let _ = writeln!(
                out,
                "! {path}: can make your machine run something, or tells agents what to do ({})",
                escape_str(why)
            );
        } else if f.reviewed.verdict != Verdict::Allow {
            let _ = writeln!(out, "! {path}: {}", reason(&f.reviewed));
        }
        if f.grant {
            let _ = writeln!(
                out,
                "! {path}: is or was a grant, which says what an agent may do. If you use it for the \
                 next one, that may do more"
            );
        }
        if !f.reviewed.explanation.is_empty() && f.sensitive.is_some() {
            let _ = writeln!(out, "  {}", escape_str(&f.reviewed.explanation));
        }
        for (line, what) in &f.secrets {
            let _ = writeln!(out, "! {path}, line {line}: looks like {what}");
        }
        if f.more_secrets > 0 {
            let _ = writeln!(out, "! {path}: {} more lines like that", f.more_secrets);
        }
        // Not the lines with a secret, unless there is another reason to show them: this
        // text can end up in a scrollback or a recording (SEC-12).
        if !f.secrets.is_empty() || !matches!(item.to, To::File { .. }) {
            continue;
        }
        if left == 0 {
            let _ = writeln!(out, "  (to see it: thrianta-sandbox diff {id} PATH)");
            continue;
        }
        match lines(item, left.min(MAX_LINES)) {
            Ok((text, missing)) => {
                left = left.saturating_sub(text.lines().count());
                out.push_str(&text);
                if missing > 0 {
                    let _ = writeln!(
                        out,
                        "  {missing} more lines: thrianta-sandbox diff {id} {path}"
                    );
                }
            }
            Err(e) => {
                let _ = writeln!(out, "  (cannot be shown: {e})");
            }
        }
    }
    if whole.verdict != Verdict::Allow {
        let _ = writeln!(out, "! all of it together: {}", reason(whole));
    }
}

/// `diff ID PATH`
pub fn lines(id: SandboxId, path: &Path) -> Result<String, String> {
    let (text, missing) = thrianta_run::lines(id, path, MAX_DIFF).map_err(|e| e.to_string())?;
    Ok(match missing {
        0 => text,
        n => format!("{text}  {n} more lines\n"),
    })
}

/// CMT-11
pub fn discard(id: &str, yes: bool) -> Result<ExitCode, String> {
    let id: SandboxId = id.parse().map_err(|_| "that is not a sandbox id")?;
    if !yes {
        if !(stdin().is_terminal() && stdout().is_terminal()) {
            return Err("this needs your answer in a terminal, or --yes".into());
        }
        // Without the list, if the agent left something that cannot be read.
        let mut n: usize = 0;
        let counted = thrianta_run::changes(id, |_, _| n = n.saturating_add(1));
        let n = counted.map_or_else(|_| "all".to_owned(), |_| n.to_string());
        print(&format!(
            "This removes {n} changes of sandbox {id} for good. The project stays as it is.\n\n  \
             yes    remove them\n  no     keep them\n"
        ));
        let sure = read_word(|w| parse(w, false), "yes or no")?;
        if sure != Some(Answer::Yes) {
            return Ok(ExitCode::FAILURE);
        }
    }
    thrianta_run::discard(id).map_err(|e| e.to_string())?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use thrianta_common::ipc::Noted;
    use thrianta_ibac::deps;

    fn id() -> SandboxId {
        SandboxId::from_random_bytes([7; 16])
    }

    fn item(path: &str, to: To) -> Item {
        Item {
            path: path.into(),
            to,
            before: None,
            copied: false,
            stripped: false,
        }
    }

    fn file(path: &str) -> Item {
        let to = To::File {
            mode: 0o644,
            size: 5,
            hash: [0; 32],
        };
        item(path, to)
    }

    fn facts(verdict: Verdict, sensitive: Option<&str>) -> Facts {
        Facts {
            reviewed: Reviewed {
                verdict,
                rules: vec!["r".into()],
                explanation: String::new(),
                noted: Noted::default(),
            },
            sensitive: sensitive.map(str::to_owned),
            secrets: vec![],
            more_secrets: 0,
            grant: false,
            packages: Packages::None,
        }
    }

    fn shown(all: Vec<(Item, Facts)>) -> String {
        shown_with(all, Noted::default())
    }

    fn shown_with(all: Vec<(Item, Facts)>, noted: Noted) -> String {
        let (items, facts): (Vec<_>, Vec<_>) = all.into_iter().unzip();
        let set = Set {
            items,
            ..Set::default()
        };
        let whole = Reviewed {
            verdict: Verdict::Allow,
            rules: vec![],
            explanation: String::new(),
            noted,
        };
        let lines = |_: &Item, _| Ok(("  + evil\n".to_owned(), 0));
        text(id(), "/p", &set, &facts, &whole, &lines)
    }

    #[test]
    fn cmt10_arguments() {
        let args = |s: &str| {
            let all: Vec<_> = s.split(' ').map(OsString::from).collect();
            commit_args(&all)
        };
        let id = id().to_string();
        let a = args(&format!("{id} src/a ./b /workspace/c --yes")).unwrap();
        assert!(a.yes);
        assert_eq!(a.only, ["src/a", "b", "c"].map(PathBuf::from));
        let a = args(&format!("{id} -- --yes")).unwrap();
        assert_eq!((a.yes, a.only), (false, vec![PathBuf::from("--yes")]));
        for bad in ["", "x", "--yes"] {
            assert!(args(bad).is_err(), "{bad}");
        }
        for bad in ["--force", "/etc/x", "../x", "a/../b", "/workspace", "."] {
            assert!(args(&format!("{id} {bad}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn sec15_only_a_whole_word_is_an_answer() {
        for none in ["", "y", "Yes", "yes no", "ye", "1", "files"] {
            assert_eq!(parse(none, false), None, "{none}");
        }
        assert_eq!(parse("files", true), Some(Answer::Files));
        assert_eq!(parse("yes", true), Some(Answer::Yes));
    }

    #[test]
    fn e21_names_cannot_forge_the_list() {
        let evil = "a\x1b[2K\x1b[1A\r\n  yes    \u{202e}ok.txt";
        let text = shown(vec![
            (file(evil), facts(Verdict::Ask, Some("Makefile"))),
            (
                item(
                    "l",
                    To::Link {
                        target: evil.as_bytes().to_vec(),
                    },
                ),
                facts(Verdict::Allow, None),
            ),
        ]);
        assert!(text.chars().all(|c| c == '\n' || !c.is_control()), "{text}");
        assert!(!text.contains('\u{202e}'));
        assert!(!text.lines().any(|l| l.starts_with("  yes")), "{text}");
    }

    #[test]
    fn e07_what_needs_an_answer_is_always_shown() {
        let mut all: Vec<_> = (0..1000)
            .map(|n| (file(&format!("src/{n}")), facts(Verdict::Allow, None)))
            .collect();
        for n in 0..60 {
            let object = format!(".git/objects/ab/{n:038x}");
            all.push((file(&object), facts(Verdict::Ask, Some(".git"))));
        }
        let hook = ".git/hooks/pre-commit";
        all.push((file(hook), facts(Verdict::Ask, Some(".git/hooks"))));
        let mut secret = facts(Verdict::Allow, None);
        secret.secrets.push((3, "a token"));
        all.push((file("src/key"), secret));
        let text = shown(all);
        assert!(text.contains(&format!("added!   {hook}")), "{text}");
        assert!(text.contains(&format!("! {hook}: can make")), "{text}");
        assert!(
            text.contains("! src/key, line 3: looks like a token"),
            "{text}"
        );
        assert!(text.contains("60 files of git's own data"), "{text}");
        assert!(!text.contains("objects/ab"), "{text}");
        assert!(text.lines().count() < 150, "{text}");
        // SEC-12: once, for the hook, and not for the file with the token.
        assert_eq!(text.matches("+ evil").count(), 1, "{text}");
    }

    #[test]
    fn ir10_packages_and_what_is_outside() {
        let mut lock = facts(Verdict::Allow, None);
        let old = br#"{"dependencies": {"react": "^18.0.0"}}"#;
        let new = br#"{"dependencies": {"react": "^19.0.0", "left-pad": "1.3.0"}}"#;
        lock.packages = deps::compare("package.json", Some(old), Some(new));
        lock.reviewed.noted.notes.push("c/d: \x1b[2K".into());
        let noted = Noted {
            outside: "OUTSIDE OF THE SCOPE OF THE TASK (1):\n  a/b: text\n    new \x1bx\n".into(),
            look: true,
            ..Noted::default()
        };
        let text = shown_with(vec![(file("package.json"), lock)], noted);
        let at = |what: &str| text.find(what).unwrap_or_else(|| panic!("{what}: {text}"));
        let order = [
            at("New packages (1):\n  new left-pad 1.3.0"),
            at("Other changes of packages (1):\n  react ^19.0.0 (was ^18.0.0, MAJOR)"),
            at("Also (1):\n  package.json: c/d: "),
            at("OUTSIDE OF THE SCOPE OF THE TASK (1):\n  a/b: text\n"),
        ];
        assert!(order.is_sorted(), "{text}");
        assert!(text.chars().all(|c| c == '\n' || !c.is_control()), "{text}");
    }

    #[test]
    fn cmt06_what_counts_as_plain_data_of_git() {
        let object = format!(".git/objects/ab/{}", "0".repeat(38));
        for yes in [
            ".git/index",
            ".git/HEAD",
            ".git/refs/heads/main",
            ".git/logs/HEAD",
            ".git/objects/pack/pack-1.idx",
            &object,
        ] {
            assert!(is_plain_git(Path::new(yes)), "{yes}");
        }
        for no in [
            ".git",
            ".git/config",
            ".git/config.worktree",
            ".git/hooks/pre-commit",
            ".git/info/attributes",
            ".git/objects/info/alternates",
            ".git/objects/ab/x",
            ".git/commondir",
            ".git/modules/x/config",
            "a/.git/index",
            "index",
        ] {
            assert!(!is_plain_git(Path::new(no)), "{no}");
        }
    }
}
