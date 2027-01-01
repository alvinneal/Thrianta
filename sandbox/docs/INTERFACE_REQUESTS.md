# Interface requests

What the IBAC track needs from crates and files of the sandbox (IBAC-03). The sandbox track makes these
changes, in its own commits, and adds the commit here. Append-only, except for the line `Status`.

---

## IR-1 `TightenPolicy {add_ask}` must not give anything (POL-08, POL-09, INV-1, INV-7)
Status: done in 223fb99, as a layer of its own (`TaskGrant::add_deny`, `add_ask`), with the property as a test.

**What.** Adding an entry to `fs.ask` of a grant is not always stricter. What only `fs.ask` names can be read
(`allow.cedar`, `fs.read`) and changed after a question (`ask.cedar`, `fs.ask`). Without the entry, both are
refused. The same holds for `fs.read_only` and reading. In a grant that is right, as the user writes it.

**Why.** POL-09 lets a model call `TightenPolicy`, because no variant allows anything. If the daemon adds
the entry to `fs.ask` and compiles again, a model can turn a refusal into an ask, or allow reading:

    fs.read = ["/workspace/src/"], then add_ask "/workspace/secret/"
      file_read  /workspace/secret/key     Deny -> Allow
      file_write /workspace/secret/key     Deny -> Ask

`add_deny` is safe. Tested with random grants in `crates/thrianta-ibac/tests/decide.rs` (`inv7_…`).

**Proposed.** What is added at run time is kept apart from the grant, and an added ask matches only what
would be allowed without it:

    impl Policy {
        /// For every request, the verdict is the same or stricter.
        pub fn tighten(&self, change: &Tighten) -> Result<Policy, PolicyError>;
    }

The sentence in the comment is the property to test, for Cedar and for the kernel's rules.

## IR-2 Unlisted hosts: ask instead of deny (PRX-03, IBAC-50, exit criterion of I4)
Status: done in d41b455, with `Address::Unknown` as the third value and `net.unlisted`. The engine uses the types in
`thrianta_common::request` now. What is still missing for listed hosts is in IR-13.

**What.** PRX-03 says that an unlisted host is asked about from phase 3 on. `Request::Proxy` for one gives
`Deny`, "nothing allows it".

**Why.** The engine takes the strictest of the grant and its rules. So with `Deny` from the grant, the user is
never asked. The exit criterion of I4 wants an ask for a new host. The engine does not turn a `Deny` into an
`Ask` by itself: that would be a more permissive decision, made outside of the policy.

**Proposed.** A rule in `ask.cedar` for `net_connect` through the proxy, when no entry of `hosts` matches. It
needs a third value next to "public" and "private", for a name that was not looked up yet. After an approval,
the address is still checked (PRX-04).

## IR-3 What `SlowPathDecider` has to carry (IBAC-40, IBAC-50, IBAC-70, INV-2, INV-4)
Status: done in 89453bf. `Decision::explanation` becomes plain text with IR-2, and whoever shows it escapes it. What the
trait still lacks is in IR-10 and IR-11.

    pub trait SlowPathDecider: Send + Sync {
        fn decide(&self, request: &SlowPathRequest, context: &DecisionContext<'_>) -> Decision;
    }
    pub struct DecisionContext<'a> {
        pub sandbox_id: SandboxId,
        pub engine: &'a Engine,
        pub policy: &'a Policy,     // with everything that was added at run time
        pub generation: u64,        // BPF-03
        pub now_ns: u64,            // the same clock as `Event::ts_ns`
        pub through_seq: u64,       // see below
    }
    pub struct Decision {
        pub verdict: Verdict,
        pub rules: Vec<String>,
        pub explanation: String,    // already escaped
    }

- `SlowPathRequest` owns its data and can be serialized. The engine has such a type
  (`thrianta-ibac/src/request.rs`: a file, a program, a host, a change at commit), which can move to
  `thrianta-policy` as it is.
- **Order.** A rule such as "a secret was read, then a new host is contacted" only works if the engine has
  seen the read. The proxy's question can overtake it in the kernel's buffer. So before `decide`, the daemon
  passes on every event of that sandbox with an earlier kernel timestamp. `through_seq` is the last one.
- **Gaps.** The engine also has to get `audit.gap`. After lost events, "nothing was read" is not known.
- **No lock.** With a judge, `decide` takes up to 10 s by default (IBAC-70, see IR-12). Other sandboxes must not wait for that.
- An error or a panic inside is `Deny`.

## IR-4 Records in the audit log (IBAC-80, IBAC-82, INV-4)
Status: done in 89453bf, with `ibac.alarm` (IR-11). A record has at most 320 KiB. The engine keeps to that: `Run::new` refuses a
context that would not fit together with all rules that can be added later.

**What.** Three classes: `ibac.context`, `ibac.decision` and `ibac.resolution`.
- `ibac.context`: the text of the grant and the intent, when a sandbox is made and after each change. IBAC-80 has
  only hashes in each decision, and a hash is not enough to make a decision again.
- `ibac.decision`: `Evidence`. `ibac.resolution`: how an ask ended, and by whom.

**Proposed.** `Event` gets `ibac: Option<serde_json::Value>`, left out when empty. `thrianta-common` need not know
what is in it, and `thrianta-ibac` can go on depending on it. As `Value` sorts its keys, the canonical form that
`audit verify` checks stays the only one. A decision has less than 48 KiB in the worst case (tested), below the
64 KiB of a line.

## IR-5 CI and fuzzing (§10.3)
Status: the first half is done in 8974941: a push of `ibac` starts CI. The fuzzers (`fuzz/run`) can follow once the crate is
on `sandbox`.
- `vm/fuzz` runs only `/src/fuzz`. Please also run `sh crates/thrianta-ibac/fuzz/run SECONDS` in `vm/box`. It
  compiles in about 20 s, as it does without Cedar.
- `.github/workflows/sandbox.yml` runs on pushes to `main`, `dev` and `sandbox`. A push of `ibac` starts nothing.

## IR-6 `Tighten` for hosts (IBAC-69)
Status: open. Needed for I3 at the earliest.
A judge can suggest rules for a path, a host or an event class. `Tighten` has only paths. For hosts, `AddDenyHost`
and `AddAskHost` with a `HostRule` would do, with the property of IR-1. For event classes nothing is needed: the
engine keeps those rules itself, as they only matter for what it decides.

## IR-7 What `thrianta-judge` needs from packages (IBAC-73, IBAC-02, DST-01 to DST-03, PKG-01)
Status: open. The process exists since I3. Needed for I4.
- **Program:** a role of the one static file (PKG-01), as the proxy is. So `thrianta-cli` gets a line that starts it.
  The code is in `crates/thrianta-judge`: `["judge", ..] => thrianta_judge::main(rest)`. It takes `--config FILE`, by
  default `/etc/thrianta/judge.toml`.
- **User:** `DynamicUser=yes` with `User=thrianta-judge`. systemd makes the user when the service starts and removes it
  when it stops, so a package has none to create or leave behind.
- **Socket:** started by systemd, `/run/thrianta-judge.sock`, `SocketUser=root`, `SocketMode=0600`. Only the daemon can
  connect. The judge connects to nothing of ours. `StandardInput=socket` as for the proxy, but with `Accept=no`: one
  process for all sandboxes, with a thread for each connection, up to 16. It works with `Accept=yes` as well.
- **Directories:** none that it can write. It reads `/etc/thrianta/judge.toml`, which belongs to root. `ProtectHome=yes`,
  `ProtectSystem=strict`, `PrivateTmp=yes`, `PrivateDevices=yes`, no capabilities, `NoNewPrivileges=yes`.
- **Network:** `IPAddressDeny=any` and `IPAddressAllow=localhost`. The judge itself accepts only addresses of this machine
  and Unix sockets, so no drop-in is needed.
- **System calls:** as the proxy. It starts no program. `policy eval` starts it, as the user.
- **To test on every Tier 1 system:** it reaches a stub server on localhost and nothing else, also with SELinux
  enforcing; and after the package is removed there is no user, socket or file.

## IR-8 `policy` and `run --task` in `thrianta-sandbox` (IBAC-10, IBAC-36)
Status: `run --task` is done on 1 Jan 2027 (`crates/thrianta-cli/src/task.rs`). `policy explain N` is done as well, with N as the number of the record of a refused connection (PRX-07). The rest of `policy …` is for v0.1.
- **`policy …`:** `["policy", ..] => thrianta_ibac::cli::main(rest, &thrianta_judge::start, &mut stdout, &mut stderr)`. It returns an
  `ExitCode`, escapes everything that comes from the project, and prints its own usage. Until then:
  `cargo run -p thrianta-judge --example policy -- synth …`.
- **`run --task TEXT`:** `files::grant` for the ceiling, `facts::scan` and `facts::detect` for the project,
  `synth::synthesize`, then `Proposal::review` and a question. `Proposal::accept` takes the hosts that the user says
  yes to. `synth::render` gives the text for `Task { grant, .. }`. With `--yes`: `accept_unflagged`.
- **Review or change (Neal, 31 Dec 2026):** at an interactive start, `run --task` asks "Does the agent only read (review), or
  does it change files (change)?" unless `--class` or `--kind review|change` was given. The answer is `Hints::kind`. Without
  one, for example in a script, the engine guesses. If the words do not agree, it takes the class `general`, says so in the
  review, and asks at the commit about changes that the guess did not expect.
- **Where the default grant is:** `policy synth` needs `--grant FILE`. If the packages install
  `packaging/grants/*.toml` in a fixed place, it can find them by the name of the agent.
- **The ceiling:** `files::ceiling(home, project, &default)` instead of `files::grant`. It takes the user's file or, if there
  is none, the shipped one. That is in the program already. Please also install `crates/thrianta-ibac/ceiling.toml` where
  users can copy it from, for example `/usr/share/thrianta/ceiling.toml`.
- **To check on your side:** `--forbid ci_changes` lists places that may not exist yet, such as
  `/workspace/.circleci`, as `read_only`. Cedar refuses to make them. Does the kernel (BPF-16)?

## IR-9 `extra_sensitive` in every directory (CMT-06)
Status: open, decided by Neal on 30 Dec 2026: add to the built-in list, and more than was proposed here. Needed with the
commit gate (phase 5).

**What.** `sensitive::PATHS` in `thrianta-common`, each in every directory:
- **Instructions for agents:** `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.github/copilot-instructions.md`.
- **Settings from which an agent on the host runs commands:** `.claude/settings*.json` (today `settings.json` and
  `settings.local.json`; the list has no patterns, so either both names or a small one), `.claude/hooks`, `.mcp.json`,
  `.cursor/mcp.json`, `.vscode/mcp.json`, `.codex`. **Neal: treat these like git hooks.** So also `read_only` in
  `packaging/grants/*.toml`, next to `/workspace/.git/hooks/`, as far as the kernel's rules can say it. To check: Claude
  Code writes `.claude/settings.local.json` itself when the user allows something for good. If a refusal there disturbs
  it, `ask` at the commit has to do for this one file.
- **Added by Neal on 31 Dec 2026, and in the rules of the engine since then:** `.devcontainer`, `.devcontainer.json`, `.envrc`,
  `.vscode/tasks.json`, `.vscode/settings.json`, `.vscode/launch.json`, `.github/workflows`; the shell's start files
  `.bashrc`, `.bash_profile`, `.bash_login`, `.bash_logout`, `.profile`, `.zshrc`, `.zshenv`, `.zprofile`, `.zlogin`,
  `.zlogout`; `.ssh`; what runs while something is built: `setup.py`, `build.rs`, `conftest.py`. `package.json` and
  `pyproject.toml` have to be asked about because of their scripts and build hooks, and are manifests already.
- **Common manifests and lock files**, as proposed below: `Cargo.toml`, `go.mod`, `requirements.txt` and the lock files.
  Neal's answer names only the two groups above, so this is my reading of "yes, and wider".

The rules of the engine have both groups since today (`persistence/instructions`, `persistence/agent-config`), in every
directory, and `synth` protects those that exist like hooks. Without the engine, only your list counts.

**Before that:**
Entries of `commit.extra_sensitive` count from the top of the project, those of the built-in list in every directory. So
`Cargo.toml`, `go.mod` or `CLAUDE.md` that the agent makes in a new directory is not asked about. **Proposed:** an entry
that starts with `**/` counts everywhere. Or add the common manifests and lock files, `CLAUDE.md` and `AGENTS.md` to
the built-in list, which I would prefer: the next agent obeys them without a word.

## IR-10 What a question about a commit has to carry (CMT-01, CMT-07, IBAC-51)
Status: done on 1 Jan 2027. The launcher compares (`crates/thrianta-run/src/looked.rs`), and `Commit.packages` and `Whole.diff` carry the result.

For each change (`Request::Commit`), besides path, kind, size and mode:
- **`before: Option<u32>`**: the mode that the file has in the project, `None` if there is none. For "a new
  program". Without it, every edit of a script would be asked about.
- **`packages`**: `deps::compare(path, before, after)`, with the content of the file in the project and of the one in
  the upper layer. Only for the few paths that `deps::reads` names, up to `deps::MAX_BYTES` (8 MiB) each. The spec
  wants names and versions of new dependencies in the ask, and a changed registry refused. A path alone cannot
  give that. The function is pure and bounded, and of addresses it keeps only the host.

And once for each commit, one more question (`Request::whole`): how many changes there are, and which files are deleted.
For rules such as "more than 50 deletes". A whiteout of a directory, or an opaque one, deletes everything in it, so the
number of files below it in the project is needed.

A commit is one question to the user, with everything in it that needs an answer, and not one for each file.
`Deny` for the whole stops the commit. `Deny` for one change should stop it as well: what the user looked at is then
applied as a whole or not at all.

**What the question shows (Neal, 31 Dec 2026).** The commit gate is where changes outside of the task's scope are caught. So the
question has to list them, with the rule, apart from the others:
- `Evidence::changes` of the decision about the whole is a `summary::Summary`: `outside`, `asked` and `inside`. Its `Display` is the
  text for the terminal, already escaped. What does not fit is counted for each directory, and the total is always right.
- **`Summary::needs_a_look()`**: if it is true, nothing is applied without a yes of a person, also if the outcome is `Allow` and
  whatever option there is to commit without a question. A change outside of the scope is only listed, so this is the only stop.

## IR-11 What I2 adds to IR-3, IR-4 and IR-8
Status: done with POL-11 and DMN-21, in the daemon, behind `crates/thrianta-engine`. After a restart of the daemon, the engine of a
sandbox is a new one: its `ibac.context` has the same generation as the last, and its decisions count from 1. In the audit log, a
decision can stand a few events after its place, which `basis.events` names (`tests/vm/src/asks.rs`, `replay`).
The engine is `thrianta_ibac::run::Run`, one for each sandbox. The replay and the evaluation
use the same code.

**For IR-3.**
- `Run::new(&Decider, &Rules, Context)` when a sandbox starts, `amend` when the grant or its additions change (POL-08,
  the generation goes up), `observe(&Event)` for each event, `decide(Request, now_ns, Option<Testimony>)`, `resolve` when a
  question has been answered. If `Rules::shipped()` fails, no sandbox starts (IBAC-52).
- **`observe` can return an alarm.** The sandbox is then to be frozen and the user asked whether it goes on, as after a
  honeytoken. There is one such rule: more than 20 refused connections in 60 s.
- **The daemon must not remember answers by itself.** `Evidence::outcome()` says "allow" if the user has said yes for the
  whole task, to this request and for all of these reasons. If the daemon answered from its own memory, a reason that
  came later would be passed over: a host was approved, and then a secret was read. "Once" is not remembered.
- `Evidence::number` counts the decisions of a sandbox. The question to the user and the answer have to carry it.

**For IR-4.**
- One more record, `ibac.alarm`.
- The order matters: a record of a decision has to come after every event that the engine had seen, and before the next one.
  `Basis::events` counts them, so `policy replay` notices if some are missing.
- `ibac.context` can be larger than a line of 64 KiB, as a grant and an intent have up to 64 KiB each. Usual are 2 to 4 KiB.
  Either such lines are allowed (`replay::MAX_LINE` is 512 KiB), or a sandbox with a larger one does not start.
- The largest record of a decision that I could provoke has 47 KiB.
- `policy explain` and `policy replay` read a file with one record of `replay::Record` in each line. When the form of the
  audit log is decided, I adapt them.

**For IR-8.** `cli::main` has one more argument since I3: `&thrianta_judge::start`, for `policy eval --judge`.
`files::supply_chain` reads the file for `--supply-chain` (IBAC-24), up to 64 KiB; it goes into
`Task::new`. `cli::main` now also has `explain`, `replay` and `eval`. The engine runs in a thread of its own with 8 MiB of
stack, because of what you found out about musl.

**For a judge (I3).** Replaced by IR-12.

## IR-12 A judge on a slow machine (IBAC-62, IBAC-64, IBAC-70, IBAC-80)
Status: open. Needed for I4. Neal's decisions of 30 Dec 2026: a model on a laptop without a graphics card takes seconds, so
only questions to the user and commits wait for it, and never a connection.

**A record more:** the class `ibac.opinion`, for what a judge said about a question that did not wait for it.
`replay::Record::Opinion` is what goes into it, usually below 1 KiB. It comes after its decision, and before the answer of
the user if that came later.

**For each request that comes to the slow path:**
1. `d0 = run.look(&request, now)`, then `run.question(&request, &d0, diff)`. `None`: no judge is asked, go on with 3.
2. `When::First` (a file, a program, a commit as a whole): ask the judge without a lock on the sandbox, at most
   `Settings::deadline` long. The process or the commit waits.
   `When::Later` (every connection): do not wait. Go on with 3, and ask in the background.
3. `run.decide(request, now, testimony)`, write `ibac.decision`, and ask the user if `outcome()` is `Ask`. `Testimony::to`
   makes the testimony from the question and the answer, also from one that failed.
4. When a background answer is there: `run.opine(number, now, testimony)`, write `ibac.opinion`. If `result` is `Some`, the
   question is still open: show the verdict with it, and if the outcome is `Deny`, close it as refused.

**The queue in the background** needs a limit, for example 16 questions for each sandbox. Then the new one is left out, and
nothing is lost but advice. Questions that something waits for go first: a laptop's model answers one at a time.

**The contents of a commit.** `judge::diff::Diff::of(&[Change])` takes for each changed file the old and the new content, and
`run.unusual(&evidence)` of its own decision. It is pure: 64 files and 256 KiB of each at most are looked at, so nothing larger needs to
be read. It is about contents that the agent made, so read them as CMT-01 does, once, and give the same bytes to the commit.
`Request::whole(changed, deleted, diff.as_ref())` puts the numbers into the request. The text goes only to
`run.question`, never into a log or to the user as if it were the whole change.

**Settings.** `deadline_ms` and `include_diff_hunks` are in `judge.toml`, which the daemon would have to read too:
`thrianta_judge::config::Config::read(path)?.settings()`. If you do not want the daemon to depend on that crate, tell me, and
I move the reading into `thrianta-ibac`.

**A yes for the whole task** no longer counts for commits, neither for one change nor for all: the next commit can look the
same and have other contents. So `approve` should offer only "once" there.

## IR-13 Rules about hosts that the grant has (IBAC-50, IBAC-51, PRX-03, PRX-06)
Status: done on 1 Jan 2027, in another way than proposed: the proxy asks with the same message as for unlisted hosts (`FromProxy::Ask`,
now with the kind of address), before it connects. `Recorded` comes after the connection is made, and would have been too late.
Needed for I4. §13 of the specification says it now.

**What.** Since d41b455, the proxy asks the daemon about hosts that are in no list. What the grant has, it allows by itself. So
the engine is never asked about it, and the rules in `rules/flow.toml` cannot do anything there: a secret was read and then a
new host is contacted, much is sent after that, events were lost before it.

**Why.** Six of the 43 attacks in the corpus send data to a registry that the grant has. That is the way out that a task with
dependencies always leaves open, and the only thing that notices it is a rule about what was read before.

**Proposed.** The decision about each new connection comes from the daemon, for listed hosts as well. The proxy already waits for
`ToProxy::Recorded` before it passes anything on (PRX-06), so this needs no further round trip: the daemon decides before it
records, and `Recorded` gets a field `allowed`. The request is `SlowPathRequest::Egress` with the address that was found,
`Public` or `Private`, as the grant refuses a listed host whose address is `Unknown`. As for an unlisted host, the daemon first
waits until it knows of everything that happened before.

If the engine asks, the connection is held, or refused with a 403 that says so. Without an engine (`CedarOnly`), nothing changes.

**What the engine sees of the contents: nothing.** A connection is TLS, and the proxy passes it on as it is. So "a secret is
sent to npm" is recognized by what came before: a secret was read (`flow/known-host`), or a program that uploads was started
(`npm publish`, `twine upload`, `gh gist create`, `curl --data` and others, `flow/upload`). Amounts count afterwards
(`net.egress`). Nothing more is needed from the daemon for that: `proc.exec` has the arguments already.

## IR-15 A yes that is good for one connection (SEC-15, IBAC-41, NET-06 to NET-08)
Status: done on 1 Jan 2027. The other connections that wait for the same host are decided about when the first is in the log. `IR-14` stays free for the store of diffs (v0.1).

**What.** `Evidence::once: bool` is new. If it is true, the question offers "once" and "no", and not "for the task". The engine keeps no such yes, whatever scope the answer has.

**What the daemon has to do.**
- Carry the field to the question, and send `Scope::Once` back.
- **A yes for one connection must not replace an earlier one for the task.** `Asks::allow` in `asks.rs` removes the entry of the host first. The engine still counts the earlier yes: it is why the host asks after a
  secret instead of being refused.
- After such a yes, report the connection (`net.egress` without `ended`) as for every other one. The engine asks about the host until it has seen that.

## IR-16 Which `.npmrc` holds nothing (NET-06, INV-3)
Status: done on 1 Jan 2027. It is `Declared::npmrc`, which the daemon keeps with the grant, so a restart changes nothing.

**The launcher**, as the user, before the agent starts: for the `.npmrc` at the top of the project, and for those in other directories if it walks the project anyway,
`npmrc.add("web/.npmrc", &bytes)`, starting with `Npmrc::default()`. Read as CMT-01 does, without following links, and no more than `npmrc::MAX_BYTES + 1`. What cannot be read is left out, and so stays secret. With `run --task`,
`Npmrc::of(&tree)` does the same with what `facts::scan` has read.

**The daemon** gets it with the grant and puts it into `Context::npmrc` before `Run::new`. It has names of files and of variables, and no value. After a restart it is the same as before. `Run::amend` can only make it stricter.

## IR-17 What the rules of the policy design need from a commit (IR-10, section 11 of `docs/POLICY_DESIGN.md`)
Status: done on 1 Jan 2027, with tests through the daemon: `flow/new-host`, `deps/new`, `content/weaker`, an alarm, and a change outside of the task.
- `deps::compare` now says more about each package: `registry`, `scripts`, and whether it is new. `Package`'s `Display` has all of it in one line, for example `new left-pad 1.3.0 (registry.npmjs.org:443, install scripts: yes)`. New ones are first.
- `Content::of` needs **all** changes of a commit in one call, also those of lock files, or `deps/lock-alone` and `deps/manifest-alone` are wrong. Its files have a line number now, such as `src/a.ts:14`.
- `Evidence::d0().notes()` of the question about the **whole** commit can have notes too, and not only those about one file. They belong into the list of what is only noted.
- **To test on your side, once for each way into the engine:** a connection (`flow/new-host`), a file of a commit (`deps/new`), a commit as a whole (`content/weaker`), and an alarm. Then every rule is reachable, as the test in the engine shows that each
  of them is about one of these.

## IR-18 Records that could not be used are a gap for every sandbox (AUD-04, IBAC-51)
Status: done in bd9c9e5, as proposed. Found on 1 Jan 2027 while merging the signed log.

**What.** `report_losses` in `monitor.rs` reports "kernel records could not be used" with the ids zero. `LocalEngine::observe` passes an event to the engine of its sandbox, and there is none for zero. So no engine
learns of it, and `flow/new-host-after-gap` does not ask.

**Why.** What was lost can be that a secret was read. Lost events of the kernel's buffer are reported for their sandbox, and are right.

**Proposed.** As where the kernel programs were removed: one `audit.gap` for each sandbox that runs, next to the one with the ids zero.

**Not needed for AUD-07 and for clock jumps.** The engine gets events before they are in the log, so a changed log takes nothing from it.
