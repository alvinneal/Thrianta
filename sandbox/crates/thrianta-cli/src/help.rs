//! What `--help` says: one page with all commands, and one for each of them.

pub const ALL: &str = "\
Runs an AI coding agent in a sandbox. It works on a copy of your project, and you decide
what is taken over.

  thrianta-sandbox run -- claude      start an agent in the project you are in
  thrianta-sandbox approve --wait     in another terminal: answer what it asks for
  thrianta-sandbox diff               see what it changed
  thrianta-sandbox commit ID          take its changes over into the project

Before the first time
  doctor      check whether this machine can run it
  grant       print the rules for Claude Code, to change them

While an agent runs
  run         start an agent
  ls          list your sandboxes that run
  approve     answer its questions
  deny        say no to a question
  events      follow what it does
  tighten     make its rules stricter
  resume      let it go on after a pause
  kill        end it

When it has ended
  diff        show its changes
  commit      apply them to the project, if you say yes
  discard     delete them

The log
  audit       check that nobody has changed it
  policy      explain why a connection was refused

More about one of them: thrianta-sandbox COMMAND --help
";

/// Each begins with how it is called.
const EACH: [(&str, &str); 15] = [
    (
        "doctor",
        "\
Usage: thrianta-sandbox doctor [--json] [--project DIR]
       sudo thrianta-sandbox doctor --probe-bpf [--json]
       sudo thrianta-sandbox doctor --unload

Checks whether this machine can run the sandbox, and says how to fix what is missing. It
changes no settings. Run it as your normal user.

  --project DIR  the project to check (default: the current directory)
  --json         print the report as JSON
  --probe-bpf    load harmless BPF programs for a moment, to measure what the kernel supports
  --unload       for development: remove all BPF programs of Thrianta. Stop the daemon first,
                 or it loads them again and ends the sandboxes that it could not observe

Exit status: 0 everything can be enforced, 3 only a part, 4 not supported, 1 error, 2 wrong usage.
",
    ),
    (
        "run",
        "\
Usage: thrianta-sandbox run [OPTIONS] -- COMMAND [ARG...]

Starts an agent in a sandbox. It sees a copy of the project as /workspace and the programs of the
system, and nothing else of this machine. What it changes stays in the sandbox until you
`commit` it.

  --project DIR  the project (default: the current directory)
  --grant FILE   the rules, a TOML file outside of the project. Without it, `claude` gets those that
                 `thrianta-sandbox grant` prints, and any other command can only read the project
  --kind review  the agent changes nothing in the project, whatever the rules allow
  --kind change  it changes what the rules allow
                 Without --kind or --class, `run` asks. In a script it does not start
  --no-isolate   NO SANDBOX: the agent has all of your rights. It is only recorded

Rules for one task:

  --task TEXT       what is to be done, in your words. The rules are made for it from the grant.
                    They allow no more than that, except for package registries in your ceiling.
                    You see them, and say yes or no. The agent does not get the text: tell it
                    yourself
  --task-file FILE  the same, from a file outside of the project

With one of these two:

  --path PATH       it changes only this. Can be repeated
  --host HOST:PORT  it needs this host. Can be repeated. ~/.config/thrianta/ceiling.toml limits it
  --forbid WHAT     network, dependency_changes, deletes, ci_changes or git_history_rewrite.
                    Can be repeated
  --class CLASS     what kind of task it is, if the guess is wrong: review, docs, test, fix,
                    refactor, feature, deps or general. Not together with --kind
  --yes             start without the question

Examples:
  thrianta-sandbox run -- claude --dangerously-skip-permissions
  thrianta-sandbox run --task \"fix the login page\" --path src/login/ -- claude

Exit status: the one of COMMAND, or 125 if it was not started.
",
    ),
    (
        "grant",
        "\
Usage: thrianta-sandbox grant

Prints the rules that `run -- claude` uses. To change them:

  mkdir -p ~/.config/thrianta
  thrianta-sandbox grant > ~/.config/thrianta/claude-code.toml
  thrianta-sandbox run --grant ~/.config/thrianta/claude-code.toml -- claude
",
    ),
    (
        "approve",
        "\
Usage: thrianta-sandbox approve [--wait]
       thrianta-sandbox approve ID [--task]

Shows what agents ask for, one question after the other, and takes your answer. An agent is paused
while its question is open. Without an answer in time, it is a no.

  --wait  stay, and show each new question as it comes
  ID      say yes to this question, without a dialogue
  --task  the yes holds until the sandbox ends. Otherwise it ends 10 seconds after it was first
          used, or after 10 minutes. Some questions can only be answered for once

If a file was refused first, the agent has to try again. Most do.
Never answer in the terminal of the agent: it can print anything there.
",
    ),
    (
        "deny",
        "\
Usage: thrianta-sandbox deny ID [--task]

Says no to a question.

  --task  the same question is not asked again until the sandbox ends
",
    ),
    (
        "ls",
        "\
Usage: thrianta-sandbox ls

Lists your sandboxes that run. Those that have ended and left changes are in `diff`.
",
    ),
    (
        "events",
        "\
Usage: thrianta-sandbox events ID

Prints what the daemon records about a sandbox from now on, as JSON with one event per line,
until it ends.
",
    ),
    (
        "kill",
        "\
Usage: thrianta-sandbox kill ID

Ends a sandbox and every process in it. Its changes stay: see `diff`.
",
    ),
    (
        "tighten",
        "\
Usage: thrianta-sandbox tighten ID (--ask | --deny) PATH

Makes the rules of a running sandbox stricter. This cannot be taken back. PATH is as the agent sees
it, below /workspace, and stands for everything in it. Files that are open stay open. A yes that
you gave for something in PATH ends.

  --ask   changes that the rules allow need your answer
  --deny  no access at all, also no reading
",
    ),
    (
        "resume",
        "\
Usage: thrianta-sandbox resume ID [--upper-mb N]

Lets a sandbox go on that was paused: for too little disk space, if there is enough now, for too
many questions or refused connections, or for an alarm. Look at why it was paused first.

  --upper-mb N  how much disk space it can take from now on, in MB
",
    ),
    (
        "diff",
        "\
Usage: thrianta-sandbox diff [ID [PATH]]

Without an ID, lists the sandboxes that left changes. With one, lists what the agent added, changed
and deleted. With a PATH in the project, shows the changed lines there. Changes nothing.

A ! marks what can make your machine run something, or tells agents what to do.
Values that look like secrets are shown as ***.
",
    ),
    (
        "commit",
        "\
Usage: thrianta-sandbox commit ID [PATH...] [--yes]

Applies the changes of a sandbox that has ended to the project: all of them, or none if one cannot
be applied. It shows them first and takes your answer.

  PATH   only the changes there. The others stay for later
  --yes  do not ask. Nothing is applied if one of the changes needs your answer, such as a git hook,
         a new package, or a line that looks like a key
",
    ),
    (
        "discard",
        "\
Usage: thrianta-sandbox discard ID [--yes]

Deletes a sandbox that has ended, with all of its changes. It asks first.

  --yes  do not ask
",
    ),
    (
        "audit",
        "\
Usage: sudo thrianta-sandbox audit verify [--key KEY] [PATH]
       sudo thrianta-sandbox audit archive

verify   checks that nobody has changed, removed or added something in the log, and names the first
         record that is wrong.
  PATH       a copy of the log, or one file of it (default: the log of this machine)
  --key KEY  the public key to check with (default: the one of this machine). The daemon writes it
             into the journal when it starts. With both, it works anywhere, and without root

archive  sets a log aside that has no signatures, from a version before there were any, and starts a
         new one that says so. Only while the daemon does not run.
",
    ),
    (
        "policy",
        "\
Usage: thrianta-sandbox policy explain N
       sudo thrianta-sandbox policy explain N

Says why a connection of an agent was refused: the host, the rule and the reason. N is the
number in the line that `run` prints:

  blocked by Thrianta: HOST (RULE): REASON. Run: thrianta-sandbox policy explain N

It knows the last 256 of your own sandboxes, until the daemon is restarted. With sudo it reads the
log, which has all of them, and also shows what the agent did before that led to it.
",
    ),
];

/// The page of a command, if there is such a command.
pub fn of(command: &str) -> Option<&'static str> {
    EACH.iter()
        .find(|(c, _)| *c == command)
        .map(|(_, text)| *text)
}

/// If the arguments ask for help: the text. Only right after the command, as `run` passes what
/// comes later on to the agent.
pub fn asked(words: &[&str]) -> Option<&'static str> {
    match words {
        ["--help" | "-h" | "help"] => Some(ALL),
        ["help", command] | [command, "--help" | "-h"] => of(command),
        _ => None,
    }
}

/// How the command is called, when it was called in another way.
pub fn usage(words: &[&str]) -> String {
    let Some((command, text)) = words.first().and_then(|c| Some((c, of(c)?))) else {
        let what = match words.first() {
            Some(c) => format!("there is no command {c:?}. "),
            None => String::new(),
        };
        return format!("thrianta-sandbox: {what}All commands: thrianta-sandbox --help\n");
    };
    let lines = text.lines().take_while(|l| !l.is_empty());
    let lines: String = lines.map(|l| format!("{l}\n")).collect();
    format!("{lines}More: thrianta-sandbox {command} --help\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_command_has_a_page() {
        for (command, text) in EACH {
            assert!(ALL.contains(&format!("\n  {command} ")), "{command}");
            assert!(text.starts_with("Usage: ") && text.contains(&format!(" {command}")));
            assert_eq!(asked(&[command, "--help"]), Some(text));
            assert_eq!(asked(&["help", command]), Some(text));
        }
        for text in EACH.map(|(_, t)| t).into_iter().chain([ALL]) {
            let long = text.lines().find(|l| l.chars().count() > 100);
            assert_eq!(long, None);
        }
        assert!(ALL.lines().count() <= 40, "it fits on a screen");
    }

    #[test]
    fn help_is_not_taken_from_the_agent() {
        assert_eq!(asked(&["run", "--", "claude", "--help"]), None);
        assert_eq!(asked(&["nothing", "--help"]), None);
    }

    #[test]
    fn wrong_usage_says_the_right_one() {
        let text = usage(&["kill"]);
        assert!(
            text.starts_with("Usage: thrianta-sandbox kill ID\nMore: "),
            "{text}"
        );
        // SEC-14: what was typed is escaped.
        assert!(usage(&["a\u{1b}[2J"]).contains("\\u{1b}"));
        assert!(usage(&[]).contains("--help"));
    }
}
