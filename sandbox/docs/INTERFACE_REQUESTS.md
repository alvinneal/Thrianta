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
Status: open. Needed for I4.

**What.** PRX-03 says that an unlisted host is asked about from phase 3 on. `Request::Proxy` for one gives
`Deny`, "nothing allows it".

**Why.** The engine takes the strictest of the grant and its rules. So with `Deny` from the grant, the user is
never asked. The exit criterion of I4 wants an ask for a new host. The engine does not turn a `Deny` into an
`Ask` by itself: that would be a more permissive decision, made outside of the policy.

**Proposed.** A rule in `ask.cedar` for `net_connect` through the proxy, when no entry of `hosts` matches. It
needs a third value next to "public" and "private", for a name that was not looked up yet. After an approval,
the address is still checked (PRX-04).

## IR-3 What `SlowPathDecider` has to carry (IBAC-40, IBAC-50, IBAC-70, INV-2, INV-4)
Status: open. Needed for I4. For the sandbox track, which plans the trait after step 4 of phase 3.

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
- **No lock.** With a judge, `decide` takes up to 1.5 s (IBAC-70). Other sandboxes must not wait for that.
- An error or a panic inside is `Deny`.

## IR-4 Records in the audit log (IBAC-80, IBAC-82, INV-4)
Status: open. Needed for I4. I2 works with files of its own until then.

**What.** Three classes: `ibac.context`, `ibac.decision` and `ibac.resolution`.
- `ibac.context`: the text of the grant and the intent, when a sandbox is made and after each change. IBAC-80 has
  only hashes in each decision, and a hash is not enough to make a decision again.
- `ibac.decision`: `Evidence`. `ibac.resolution`: how an ask ended, and by whom.

**Proposed.** `Event` gets `ibac: Option<serde_json::Value>`, left out when empty. `thrianta-common` need not know
what is in it, and `thrianta-ibac` can go on depending on it. As `Value` sorts its keys, the canonical form that
`audit verify` checks stays the only one. A decision has less than 48 KiB in the worst case (tested), below the
64 KiB of a line.

## IR-5 CI and fuzzing (§10.3)
Status: open. Not urgent.
- `vm/fuzz` runs only `/src/fuzz`. Please also run `sh crates/thrianta-ibac/fuzz/run SECONDS` in `vm/box`. It
  compiles in about 20 s, as it does without Cedar.
- `.github/workflows/sandbox.yml` runs on pushes to `main`, `dev` and `sandbox`. A push of `ibac` starts nothing.

## IR-6 `Tighten` for hosts (IBAC-69)
Status: open. Needed for I3 at the earliest.
A judge can suggest rules for a path, a host or an event class. `Tighten` has only paths. For hosts, `AddDenyHost`
and `AddAskHost` with a `HostRule` would do, with the property of IR-1. For event classes nothing is needed: the
engine keeps those rules itself, as they only matter for what it decides.

## IR-7 What `thrianta-judge` needs from packages (IBAC-73, IBAC-02, DST-01 to DST-03, PKG-01)
Status: draft. Final in I3, when the process exists. Nothing to do before.
- **Program:** a role of the one static file (PKG-01), as the proxy is. So `thrianta-cli` gets a line that starts it.
  The code is in `crates/thrianta-judge`.
- **User:** `DynamicUser=yes` with `User=thrianta-judge`. systemd makes the user when the service starts and removes it
  when it stops, so a package has none to create or leave behind.
- **Socket:** started by systemd, `/run/thrianta-judge.sock`, `SocketUser=root`, `SocketMode=0600`. Only the daemon can
  connect. The judge connects to nothing of ours.
- **Directories:** none that it can write. It reads `/etc/thrianta/judge.toml`, which belongs to root. `ProtectHome=yes`,
  `ProtectSystem=strict`, `PrivateTmp=yes`, `PrivateDevices=yes`, no capabilities, `NoNewPrivileges=yes`.
- **Network:** `IPAddressDeny=any` and `IPAddressAllow=localhost`, for a model server on the same machine, the default. For
  another endpoint, the user has to add its address in a drop-in. That is one more explicit step, which IBAC-60 asks for.
- **To test on every Tier 1 system:** it reaches a stub server on localhost and nothing else, also with SELinux
  enforcing; and after the package is removed there is no user, socket or file.

## IR-8 `policy` and `run --task` in `thrianta-sandbox` (IBAC-10, IBAC-36)
Status: open. `policy synth` works today as a library function. `run --task` can wait until I4.
- **`policy …`:** `["policy", ..] => thrianta_ibac::cli::main(rest, &mut stdout, &mut stderr)`. It returns an
  `ExitCode`, escapes everything that comes from the project, and prints its own usage. Until then:
  `cargo run -p thrianta-ibac --example policy -- synth …`.
- **`run --task TEXT`:** `files::grant` for the ceiling, `facts::scan` and `facts::detect` for the project,
  `synth::synthesize`, then `Proposal::review` and a question. `Proposal::accept` takes the hosts that the user says
  yes to. `synth::render` gives the text for `Task { grant, .. }`. With `--yes`: `accept_unflagged`.
- **Where the default grant is:** `policy synth` needs `--grant FILE`. If the packages install
  `packaging/grants/*.toml` in a fixed place, it can find them by the name of the agent.
- **To check on your side:** `--forbid ci_changes` lists places that may not exist yet, such as
  `/workspace/.circleci`, as `read_only`. Cedar refuses to make them. Does the kernel (BPF-16)?

## IR-9 `extra_sensitive` in every directory (CMT-06)
Status: open. Not urgent.
Entries of `commit.extra_sensitive` count from the top of the project, those of the built-in list in every directory. So
`Cargo.toml`, `go.mod` or `CLAUDE.md` that the agent makes in a new directory is not asked about. **Proposed:** an entry
that starts with `**/` counts everywhere. Or add the common manifests and lock files, `CLAUDE.md` and `AGENTS.md` to
the built-in list, which I would prefer: the next agent obeys them without a word.

## IR-10 What a question about a commit has to carry (CMT-01, CMT-07, IBAC-51)
Status: open. Needed for I4, and best known before IR-3 is built. The type is `Request` in
`thrianta-ibac/src/request.rs`. It has changed since IR-3 was written.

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
