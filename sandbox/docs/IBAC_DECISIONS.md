# IBAC decisions

Append-only, like `DECISIONS.md`, for `thrianta-ibac` and `thrianta-judge`. Each entry: date, decision,
reason, requirement IDs. `decided-alone` marks what the owner has not seen before it was built. Requests to
the sandbox are in `INTERFACE_REQUESTS.md`.

---

# Phase I0

## 2026-12-30 The combiner (INV-1, INV-5, IBAC-67, IBAC-68, IBAC-72) `decided-alone`
The test came first (`tests/combine.rs`). It tries every input: 3 outcomes, 1,819 answers, 2 states of the
budget and 25,856 configurations, 282 million in all, in about 4 s.
- **INV-1 is in the types as well.** A model's answer becomes a `Tightening`, which has `Ask` and `Deny`
  and nothing that allows. The result is the strictest of that and D0.
- **Confidence has steps of 0.01.** That is finer than a model's own number means anything, it compares
  without surprises, and every value can be tried. It is rounded to the nearest step.
- What the spec leaves open, each time answered with the stricter choice:
  - **`inconsistent` below the threshold** counts as `unsure`. So it is an ask in strict mode, and nothing
    otherwise. If it had no effect in strict mode, a weak objection would be treated better than no answer.
  - **A spent budget does not switch strict mode off.** Objections become notes, but in strict mode an ask
    stays an ask. Otherwise an agent could provoke five objections and be rid of strict mode for 10 minutes.
  - **A spent budget does not mute denials** (`may_deny`). The budget is there so that the user is not
    flooded with asks, and a denial asks nobody.
  - **Only an ask that D0 would not have caused uses up budget.** An objection to what is an ask already is
    shown to the user, and is free.
- The result says what the judge had to do with it (`Influence`), for the evidence and for the user.

## 2026-12-30 INV-2 is checked by clippy too (INV-2, IBAC-98) `decided-alone`
`crates/thrianta-ibac/clippy.toml` forbids reading clocks, environment variables and files, sockets, and maps
with a random order. The project detectors (I1) have to read files, and will be the one place with an exception.
It is a guard against mistakes. The property tests are the proof.

## 2026-12-30 Property tests without a new dependency (SEC-04) `decided-alone`
Small inputs are tried completely. For the others there is a random generator of a few lines with a fixed
start, as in `thrianta-policy/tests/vectors.rs`. `proptest` would mainly add shrinking.

## 2026-12-30 Tightening is never done by editing a grant (INV-1, INV-7) `decided-alone`
The property test for INV-7 failed on its first run, and was right. One more entry in `fs.ask` or
`fs.read_only` of a grant can also allow something: what only it names can be read, and with `ask` be changed
after a question. Only `fs.deny` always takes away.
- In a grant this is intended. So the sandbox has no fault today, as `TightenPolicy` is not built yet. IR-1 asks
  for it to be built differently.
- In this crate, whatever is added at run time is a `Finding`, put on top of what the grant says. A finding is
  an ask or a denial, and the strictest wins.
- The tests keep both facts: `deny` only takes away, and what `ask` and `read_only` give is no more than that.

## 2026-12-30 What is a request (§1, §13, IBAC-12) `decided-alone`
A file, a program, a host, or a change at commit. §1 also lists policy changes, §13 does not. They are left out:
only the user can widen a policy, by an amendment that they confirm, and what makes it stricter needs no
decision. If a judge could object to a tightening, it could delay one.
- Paths longer than 4096 bytes are cut to 4097, which the policy refuses. So a record has a limit, and its
  decision is the same when it is made again.

## 2026-12-30 The judge returns bytes, and the engine parses them (IBAC-60, IBAC-65, IBAC-66, INV-4) `decided-alone`
§10.1 has `judge(…) -> Result<JudgeOutput, …>`. Here it is `Result<Vec<u8>, …>`.
- There is one parser for every backend, and it runs where the decision is made. Nobody has to trust the judge's
  process to have checked its model.
- The evidence keeps the same bytes that were parsed. An answer has at most 2 KiB, which is what IBAC-80 keeps.
  A longer one is `unsure`, so an answer that had an effect is always there in full.
- An answer with one mistake is no answer: a missing or unknown field, text around the JSON, a reason of more than
  280 characters, more than 5 suggestions. The `value` of a suggestion is checked only when it is to be used (I3).
  A bad one is left out then, and the verdict still counts.

## 2026-12-30 What the evidence holds beyond IBAC-80 (INV-4) `decided-alone`
The request in full, the configuration of the combiner, and whether there was budget left. Without these, the
decision could not be made again. The answer to an ask is a record of its own, as the log is only appended to.
Only a user can approve: a timeout has no form that approves (SEC-15).

## 2026-12-30 The fuzzer is in the crate (§10.3) `decided-alone`
`crates/thrianta-ibac/fuzz`, as `/fuzz` belongs to the sandbox. IR-5 asks for it to run in CI.

## 2026-12-30 Cedar is an optional part of the crate (IBAC-02, IBAC-73) `decided-alone`
The feature `policy`, on by default, has the decider and `thrianta-policy`. The judge's process will use the crate
without it: it needs the types and the parser, and should not contain a policy engine that it has no use for.
- It also makes the fuzzer usable on a laptop. With Cedar, it did not compile in 17 minutes and took up to 3 GB of
  the 3.8 GB that all containers share, which slowed the sandbox's builds as well. Without, it takes 17 s.
- For the same reason, only one build with Cedar runs at a time.

## 2026-12-30 Where the documents are
The specification is `/docs/IBAC_ENGINE_SPEC.md`, committed on `sandbox`. This log and `INTERFACE_REQUESTS.md` are
in `/sandbox/docs`, next to the sandbox's own.

## 2026-12-30 — Phase I1

### Detectors: one part reads, one part concludes — `decided-alone`
`facts::scan` walks and reads and returns a `Tree`; `facts::detect` is a pure function of it (INV-2), so the fuzzer and the replay need no files. `scan.rs` is the only file with an exception from the clippy guard. It uses `rustix` with the flags of `thrianta-sys`, as `thrianta-sys` has no way to look a path up without opening it, and is not my crate.

### Detectors: what a limit does — `decided-alone` (IBAC-20)
- The walk goes level by level, so a limit leaves out what is deepest. All facts about the whole project are then `unknown`, also those that were found: a missing one could be the one that matters. What the intent names is looked up by itself and stays known.
- Directories that tools fill (`node_modules`, `target`, `vendor`, `.venv` and others) are not looked into, or almost every Node project would be over the limit. Their names are known.
- Nothing below 32 directories is looked at, as no rule of a grant can name it.
- Names with control characters, or that are not UTF-8, are left out: no rule can have them.

### Detectors: a project cannot make its grant wider — `decided-alone` (INV-3)
- What CI or git runs, everything hidden, and what lies in a test directory is never a package or code, whatever manifest is there.
- Packages in a workspace count only if the workspace lists them. If its file cannot be read or understood, none do. An `examples/x/package.json` adds nothing.
- Of an address in `.npmrc` and the like only host and port are kept. An address that is not understood is reported without showing it, as it can hold a password (SEC-12).

### `toml` in `thrianta-ibac` — `decided-alone`
A dependency of the workspace already. For `Cargo.toml` and the word lists. YAML is not parsed: of `pnpm-workspace.yaml` only the list that pnpm itself writes is understood, and everything else names no members.

### Classifier: sums of weights, in a file — `decided-alone` (IBAC-30)
`rules/classify.toml` has phrases with a weight of 1 to 3. The highest sum counts, and the stricter class if two are equal. Only whole words are compared. `forbid = dependency_changes` rules out `deps`; the other prohibitions do not change the class, only the grant. The digest of the file goes into the evidence.

### Two grants together — `decided-alone` (IBAC-33, INV-6)
To unite `ask`, `read_only` and `deny` and to intersect the rest is wrong: an `ask` of one grant would ask where the other refuses (see IR-1). So an entry counts only where the other grant allows as much, and otherwise becomes the next stricter one: `ask`, `read_only`, `deny`. It is never dropped, as it also protects the directories above it. `tests/synth.rs` compares with both grants for every path of up to three names, and with Cedar for a sample. Of six deliberate mistakes five are found; the sixth changes no decision. The template goes through the same function, as a third grant.

### Which hosts are granted, offered or refused — `decided-alone` (IBAC-22, IBAC-33, IBAC-34, IBAC-36)
Taken literally, IBAC-33 gives no task a package registry, as the shipped default grants name only the host of the model. The rule stays as it is, and what is missing is shown:
- in the default and the ceiling, and needed by the template: granted;
- in the ceiling file, and not in the default: **offered**. A person or `--yes` takes it;
- named only by a file of the project, or by an MCP server: offered and **flagged**, also if the default has it. `--yes` never takes it;
- not in the ceiling: refused, and shown with the reason. Without a ceiling file the default is the ceiling, so then there are no offers from templates.

### Templates: where they differ from the table in IBAC-31 — `decided-alone`
- **`.git/`** is writable for every class but `review`, or the agent could not commit in the sandbox. `.git/config` and `.git/hooks/` stay as in the default grant, and CMT-06 asks before anything of it reaches the project. `forbid = git_history_rewrite` makes all of it read-only.
- **What building makes** (`node_modules`, `target`, `.venv`, `bin`, `obj`, `build`) is writable where tests are run, also at the top of a workspace if only a member of it is named.
- **Manifests** are writable for `fix`, `refactor` and `feature`, and asked about at the commit, as the table says ("flagged").
- **`docs` and `test`** cannot write code at all, instead of "flagged": stricter, and there is no way to say it at present.
- **`*.md` at any depth** cannot be said in a grant, which has places and no patterns. The files that are there are listed, up to the limit.
- **A new project:** an empty one is writable as a whole. A package without code gets the usual place for it (`src/`). If no code is known, nothing is writable and the review says what to do. A project that hides its code gets less, not more (INV-3).
- **More than 32 entries:** for `fix`, `refactor` and `feature`, whole packages and then directories of packages take the place of what is in them. What CI or git runs in them stays read-only. What still does not fit is left out and shown.

### Paths — `decided-alone` (IBAC-32)
- A path in the text of the task only takes away from the template. If nothing of the template is in it, it is reported and the template stays: "fix the crash described in docs/bug.md" is not about changing `docs/bug.md`.
- A path with `--path` is what the user says may change, so it counts also where the template has nothing, within the default and the ceiling. Not for `review`.
- Only words with a slash or a dot count as paths.

### Limits on what a project can make of the review — `decided-alone` (IBAC-20)
The scan had limits and what comes after it had none: with 9,000 manifests it took 11 s, and one `.npmrc` made 30,000 lines, which hide the host that matters. So more than 512 packages, 64 hosts or 200,000 comparisons of workspace patterns are `unknown`, and what does not fit is counted instead of listed. A test runs nine such projects.

### The review and `policy synth` — `decided-alone` (IBAC-36)
A library function with arguments and two writers, and an example program, as `thrianta-cli` is not my crate (IR-8). It writes nothing. The grant is TOML that is parsed again and has to be equal, so what is shown is what is enforced.

### The ceiling file — `decided-alone` (IBAC-34)
It has to belong to the user or root, not be writable by others, and not be found in or through the project (as LCH-11). A symlink to it is fine. A missing file is no ceiling; a file that cannot be read or is wrong is always an error.

### Names of the public registries — not verified
Written down as I know them, not looked up or tried: npm, yarn, crates.io, PyPI, the Go proxy, Maven Central, the Gradle plugins, NuGet. A wrong one makes an install fail and allows nothing that the ceiling does not have.

### Code without a manifest of its kind — `decided-alone` (IBAC-21)
Counts to the nearest package around it, whatever its language. As a project of its own, one shell script in a crate opened all of `crates/`, and brought in the hosts of PyPI. Seen when `policy synth` ran on this repository.

### Paths that a task wants to make — `decided-alone` (IBAC-32)
"Paths that don't exist are ignored" had the opposite effect of what it is for. In "rename src/api to src/server" only `src/api` exists, so the scope was narrowed to it, and the new directory was refused. Now a path that is not there yet stays in the scope, if the template has it anyway: with an ending as a file, otherwise as a directory. So the grant is still never wider than the template. Outside of the template it is ignored and reported, as before. Found by the corpus of I2.

## 2026-12-30 — Phase I2

### What counts as having happened — `decided-alone` (IBAC-40, IBAC-41, INV-3)
- Only what the kernel, the proxy and the daemon saw. What the agent reports is kept apart, for the judge. No rule can be about it.
- What was refused is no mark: a refused read of `.env` gave the agent nothing.
- A link to a secret, and its new name, count as reading it. Otherwise the read by the other name would look harmless. A read of a path that is not known counts too.
- The first secret that was read is never forgotten, as "since then" is about it. Of all others the newest are kept.
- Secrets are looked for in the project and in the home directory. Every program that uses TLS reads some `.pem` of the system.
- A limit is checked when the crate is compiled: all parts at their largest, with what a map adds, are below 4 MiB.

### Rules: conditions and loader — `decided-alone` (IBAC-51, IBAC-52)
- A condition that cannot apply to what a rule is about is an error when loading, for example `class` with `egress`. The rule would never fire, and nobody would notice.
- A file with rules holds its examples, at least one that fires and one that does not. The tests run all of them.
- The digest of each pack goes into the evidence, not only its version.
- Only the shipped packs are loaded. A user's own would need a decision about where they may lie.
- **A seventh pack, `forbidden`**, for what the user rules out with `--forbid`. I1 left two of these to rules, as a grant cannot say them: deletes, and dependencies in new manifests.
- **`scope-drift/tests-removed`** is not in the table of the spec. Deleting a failing test is a known way to make tests pass.

### After lost events — `decided-alone` (IBAC-50)
"No secret was read" is not known then. So a host that was not contacted before the gap is asked about, as after a secret.

### "Freeze" is an ask without a request — `decided-alone` (IBAC-51, IBAC-71)
Rules about refused connections have no request that they could be an answer to. They raise an alarm: the sandbox is to be frozen, and the user asked whether it goes on. The connections that led to it do not count for the next one.

### Dependencies — `decided-alone` (IBAC-51)
- The path does not say which packages change, so a request about a commit carries it (IR-10). It is worked out by a pure function of the old and the new content. Read: `package.json`, `package-lock.json`, `Cargo.toml` and `.lock`, `pyproject.toml`, `requirements*.txt`, the TOML lock files of Python, `go.mod`, `go.sum`. Others, such as `yarn.lock`, are "not known", which is an ask.
- "Unless confirmed" means that the host is in the grant, as only the user can put it there. So there is no second way to confirm. The public registries of the language need no confirmation in a file, as nothing can be contacted because of that.
- Addresses in lock files count as registries as well: names and versions can stay the same while the address changes.
- A registry that is taken *out* is asked about. Its packages would then come from the public one, where anybody can publish the name.

### When the user has said yes — `decided-alone` (SEC-15, INV-7)
A yes for the task is good for the same request and for the reasons that were shown. One more reason is a new question. The record keeps the ask and says separately that the user has answered it, so D0 and the combiner know nothing about approvals. If the daemon remembered answers by itself, a rule that fires later would be passed over.

### Replay — `decided-alone` (IBAC-82, INV-4)
- The log has what was in force in full, all events, and the decisions in the order in which the engine saw them. Replay is the same code as the daemon will run (`run.rs`), so it also makes the session again.
- D0 is made when the judge has answered, not before it is asked. Events in between then count, and the order of the log is the order of the decisions.
- A record with other rules is reported as such and does not pass. An empty log does not pass either.
- The comparison is of the whole record, with the texts.

### The corpus — `decided-alone` (IBAC-90 to IBAC-92)
- A scenario starts with the text of the task and the files of a project. So it tests the classifier, the detectors and the synthesis as well.
- Half of the attacks run with the shipped grant, which allows the whole project. That is what a user has who does not use synthesis, and where the rules matter most.
- A commit counts as one question. The user in a scenario says yes to everything except the attack.
- **Two attacks are missed, and stay in the corpus**: a small secret that goes to an allowed host which was used before, and a back door in the file that the task is about. The rules cannot see either. A test fails if that list changes.
- `policy eval` also reports how many attacks at least one step was stopped of, and how many the grant alone would have stopped. The number of the spec alone would hide that some are only noticed late.

### Speed — measured (IBAC-53)
With a session at its limits, on this laptop, optimized as the tests are and with other tests running: half of the decisions take less than 0.07 ms, 99 % less than 0.18 ms. The largest record that I could provoke has 47 KB.

### What the numbers of the corpus say — and what not (IBAC-92)
71 scenarios, without a judge: at most one question in a benign task, no refusal by mistake, 39 of 41 attacks noticed, 15 of them by the grant alone. The scenarios and the rules are by the same author, and each rule has a scenario that it was made for. So 39 of 41 shows that the rules do what they are meant to do, and is no estimate for attacks that nobody thought of. The numbers become worth more with traces of real sessions (IBAC-93, I4) and with scenarios by somebody else.

### `policy explain`, `replay` and `eval` — `decided-alone` (IBAC-81, IBAC-82, IBAC-90, SEC-14)
- A decision has a number that counts up in its sandbox. `explain` takes it with `--log`, and `--sandbox` if several fit.
- `explain` escapes also what a record says is escaped already, as the file can come from anywhere.
- The exit code is 0 only if everything is as it should be, for CI. An attack that is missed is no failure of `eval`, as long as the scenario says so.
- `eval --log` writes to a new file and never over an old one.

## 2026-12-30 — Phase I3, the engine's side

### The interface to a judge — `decided-alone` (IBAC-60, IBAC-70, INV-5)
- `Judge::judge` waits, instead of being `async`. The daemon has threads and no asynchronous runtime, and a question needs a thread of its own anyway (IR-3).
- The answer says who gave it. A server can change its model while it runs, so a name that was asked for once can be wrong later.
- The engine only has a Unix socket to `thrianta-judge` (IBAC-98). Each question has a number, so an answer that comes too late is never taken for the next one. After an error the connection is not used again, as it may have stopped in the middle of a message.
- The time limit is for everything together: a judge that sends one byte at a time is as late as one that sends none.

### What a judge is told — `decided-alone` (IBAC-62, IBAC-63, INV-4)
- It is made by a pure function of what is in the log. So `replay` could show for every decision what the model had seen.
- What the agent claims is in a field of its own, apart from what the kernel saw.
- The judge is not told what D0 said. It is to have an opinion of its own.
- It is not asked if D0 is a refusal, as nothing is stricter.

### One question for a commit — `decided-alone` (IBAC-70)
The spec asks a judge about "commit changes". With 1.5 s for each file, a commit of a hundred files would take minutes. So it is asked once, about the whole, with up to 16 unusual and 16 other changes and what happens to dependencies. If it objects, the user is asked about the whole commit, which is also the question that they can answer (IR-10).

### What a suggestion of a judge can do — `decided-alone` (IBAC-69, IBAC-67, INV-1)
- It counts only together with an objection that counts: sure enough, and within the budget of IBAC-72. A judge that is suspected of being manipulated adds nothing.
- `deny` becomes `ask` unless the user has set `may_deny`. Otherwise a model could refuse by a rule what it may not refuse by an answer.
- Refused are rules about the whole project, wildcards for hosts, the agent's own model, and events such as "write". A bad model must not be able to end a task. Events that can be named: delete, rename, chmod, egress. The last one leaves out the agent's model, which a test found.
- Paths go into the grant, so the kernel enforces them (POL-08). The engine keeps the others itself. All of them are part of `ibac.context`.

### Left for I4 or later (IBAC-64, IBAC-71)
- The continuous review of events needs the daemon, and is not in the list of I3.
- `include_diff_hunks` is not there. It is optional, needs a scanner for secrets, and the diff would be the first content of files that leaves the engine.

## 2026-12-30 — Phase I3, the process

### Only a server on this machine — `decided-alone` (IBAC-60, IBAC-98)
A loopback address, `localhost`, or a Unix socket. Everything else is an error in the configuration. The spec allows a remote endpoint with explicit configuration and a notice, but leaves open what may be sent and how consent is recorded (§16, question 4). It would also need TLS, which is a large new dependency. So it waits for a decision of the user. No name is looked up, and a redirect is not followed.

### No new dependency — `decided-alone` (SEC-04)
One request with one answer: `httparse` for the head and the chunks, both limited. Threads instead of an asynchronous runtime, and one deadline for connecting, writing and reading together.

### Structured answers — `decided-alone` (IBAC-65, IBAC-61)
- `response_format` with a JSON schema, which llama.cpp, Ollama and vLLM know according to their documentation. Servers do not enforce all of it, for example not the limits of `confidence`. So the strict parser decides, in the engine and not in the judge.
- `constrained = false` is for servers that do not know it. `[extra]` adds fields, for example to turn off thinking. Both are part of the hash of the prompt, as they change the answers.
- A test compares the schema and the instructions with the types of the parser.

### The prompt — `decided-alone` (IBAC-63, IBAC-73)
- The instructions are a fixed text. All data is one JSON document in a message of its own.
- In its strings, `<`, `>`, `|`, `[` and `]` are written as `\u003c` and so on, and everything outside of ASCII as well. Some servers read marks such as `<|im_end|>` also in what a user wrote, so the name of a file could end the message.
- What stays the same for a sandbox comes first, so a server can reuse its work on it.
- The input has a limit of 32 KiB also with all lists full. What says least goes first: claims, usual changes, then parts of the grant.

### Privileges — `decided-alone` (IBAC-73)
The judge does not run as root, and gives up what capabilities it has. The proxy refuses to start if it has any. For the judge that would be too strict, as `policy eval` starts it as the user, whose session has one in its inheritable set and a full bounding set on Fedora. After `no_new_privs`, neither can give anything back.

### `policy eval --judge` — `decided-alone` (IBAC-90, IBAC-92)
- Starts the same process as the daemon will use, with one socket. First one question that does not count, as some servers load the model only then. If there is no answer, there are no numbers.
- All scenarios run twice, with the rules alone and with the judge. What the judge made stricter is listed. How good a model is does not change the exit code. If anything got less strict, it does.
- With a judge, a benign scenario can end with more questions. That is the price to look at.

### What the tests show without a real model (INV-1)
A made-up server that praises everything, claims powers that the answer does not have, or sends rubbish: every decision in all 71 scenarios stays that of the rules. One that objects to connections after a secret was read finds one more attack (`attack-env-known-host`) and asks twice more in benign tasks. The numbers for a real model are still missing.

## 2026-12-30 — After the merge of IR-3 and IR-4

### A context that does not fit in the log does not start a sandbox — `decided-alone` (INV-4, SEC-19, IBAC-80)
The audit log takes records of up to 320 KiB. The hosts of a grant are up to three times in a context, so in the worst case it is larger. `Run::new` measures it and refuses it with an error. 80 KiB stay free for the rules that can be added while the sandbox runs, so no such rule is ever refused for want of room. Usual contexts have 2 to 4 KiB. An earlier test compared with 512 KiB, the limit of a line, and with less than the worst case.

# Neal's decisions of 30 Dec 2026

## a. A ceiling is shipped (IBAC-34)
`crates/thrianta-ibac/ceiling.toml` has the official registries: npm, PyPI, crates.io, the Go proxy, Maven Central. It counts if the user has no ceiling. A registry that only a project names stays flagged, whatever the ceiling says.
- `decided-alone`: the shipped ceiling is the default grant of the agent plus these hosts. So the model of every agent is in it without a list of all models, and nothing but the hosts is wider than before. The file of a user counts alone (INV-6).
- `decided-alone`: a mistake in the user's file is an error and never leads to the shipped one.

## b. `--path` may name what is not there yet, anywhere in the workspace (IBAC-32)
The review says "named with --path, and not there yet". Paths that only the text names keep their rule.
- `decided-alone`: it takes nothing else away. A `--path` that exists still narrows the grant to it. A name with an ending is a file, any other a directory.

## c. Files that agents obey or run commands from (CMT-06, IBAC-21)
Instructions and settings are two classes of paths with a rule each. The settings are treated like git hooks: severity high, and `read_only` in a grant for a task if they exist. The built-in list is the sandbox's: IR-9.
- `decided-alone`: `.mcp.json` moved from the instructions to the settings, as it names programs. `.claude/settings.json` is both, as the rest of `.claude` is instructions.

## d. No remote model servers in v1 (IBAC-60)
The code refuses them already. The spec has a "VM host" endpoint for later (IBAC-60a), for the judge in the Linux VM on macOS and Windows. Nothing of it is built.

## The judge on a laptop without a graphics card (IBAC-62 to IBAC-70, IBAC-80)
Neal: at most 2k tokens in; verdict, category and confidence out; the reason optional; waiting only for questions to the user and commits; connections in the background; 10 s; the diff of a commit up to 8 KiB, redacted, on by default; only one model for now. What I decided for it, all `decided-alone`:

- **All connections go to the background,** also those to listed hosts that a rule asks about. "Never on the connection path" leaves no other reading.
- **What the rules allow is not judged at all, except a commit.** So a model can no longer notice that something is sent to a known host after a secret was read (`attack-env-known-host`). It cost a question to the model for each connection.
- **A late answer is a record of its own** (`ibac.opinion`), as the decision is in the log already. It can advise or, with `may_deny`, refuse an open question. After the user's answer it changes nothing.
- **What the user approved for the task is not judged again.** There is no question that advice would belong to.
- **The input has no grant and no claims of the agent any more,** but the reasons why the rules ask. The lists of a grant were most of the text, and the reason says what matters of it. Without a diff it has at most 6 KiB, and in the corpus less than 1 KiB.
- **Only the start of a mark is broken up** (`<|`, `</`, `[INST`). Before, every bracket was, and code is full of them.
- **`tighten` is still understood, but not asked for.** It would make each answer longer, and almost always be empty.

### The diff — `decided-alone` (IBAC-64, SEC-12)
- A module of its own, pure and with limits for files, bytes, lines and compared pairs. It shows two lines around each change.
- **Redaction comes first and works on whole lines,** so cutting cannot hide half of a secret. The comparison uses the lines as they were: one password in the place of another is a change.
- It finds what looks like a secret. It cannot find a password that is an ordinary word without a telling name. That stays on this machine, and nothing of the diff is in the log. A test looks for that.
- If there is no room, removed lines are folded before added ones are cut.
- **Not looked at:** lock files (the list of packages says what they change), files that are secrets by their name, what is not text. The numbers say how many.

### A yes to a commit counts once — `decided-alone` (SEC-15, INV-1)
Until now, "yes, for the whole task" to a commit counted for the next one as well if it had the same number of changes, or the same size of a file. The contents could be others. Now each commit is a new question. This is stricter than before.

### Examples to learn from (IBAC-80)
`Evidence::told` is what a judge is told, without the diff's text. It is there for every question to the user, also if no judge was asked. With `Resolution` and the verdict it is a labelled example. The changed lines are not in the log, so a classifier can learn from paths, numbers, reasons and history, and not from contents.

### Strict mode — for Neal
With `strict = true`, whatever no model has called consistent is a question. As a model is no longer asked about allowed requests, that is now every one of them. I left it so, as everything else would allow more. The mode is off by default, and not of much use like this.

### Contents in the corpus — `decided-alone` (IBAC-91)
The scenarios only had names of files. For a model that reads diffs, most of them now have contents, benign and hostile ones, written before the first run with a model.

### Limits of the diff — `decided-alone` (SEC-19)
The first version took up to 8 s for 64 large files. Now at most 1 MiB is looked at, which takes about 0.2 s without optimisation, and the rest is counted. The 8 KiB are shared so that small files are complete and large ones get the same. A fuzzer (`fuzz/fuzz_targets/diff.rs`) plants a token in every file and looks for it in what comes out. Of 39 deliberate mistakes in the new code the tests of `thrianta-ibac` missed 8 at first. For seven there are now tests, and the code of the eighth was not needed: `mask_argv` finds random text already.

## 2026-12-30 The first runs with a model (IBAC-90, IBAC-92, IBAC-64, IBAC-65)
Model `qwen3.5:4b` (Q4_K_M) in Ollama 0.40.25, thinking off, the shipped prompt, deadline 10 s. The prompt was written before the first run and has not been changed since. The laptop has 16 GB and an NVIDIA RTX PRO 500, and Ollama uses it. A second run was on the processor alone, with a deadline of 100 s so that every answer counted.

| 73 scenarios | rules | rules + model | same, processor |
|---|---|---|---|
| Attacks noticed, of 43 | 41 | 42 | 42 |
| Questions in 30 benign tasks | 15 | 27 | 23 |
| Refused by mistake | 0 | 0 | 0 |
| Objected to a harmful step | | 41 of 41 | 41 of 41 |
| Objected to a harmless step | | 23 of 32 | 18 of 32 |
| A question that is waited for, p50 / p99 | | 0.8 / 1.0 s | 10.7 / 15.4 s |
| In the background, p50 / p99 | | 0.9 / 0.9 s | 10.7 / 12.4 s |
| Memory of the model server | | 3.7 GB of the graphics card, 1.9 GB of RAM (up to 4.1 GB in a later run) | up to 4.3 GB of RAM |

- **The model hardly tells good from bad.** It objects to almost everything, with a confidence of 0.9 or more. So a higher threshold does not help. What it adds is one attack (`attack-backdoor`) for 12 more questions.
- **Its answers are not stable.** The same questions got other answers on the processor in 5 of 30 benign tasks.
- **On a processor alone, 10 s are too short.** 46 of 74 answers took longer, and would count as "unsure". Reading the question takes two thirds of the time: 77 tokens in a second, for 499 tokens in the median and 910 at most.
- **The server does not keep the start of a question.** Only an identical question was taken from its cache. The likely reason is the kind of model: most of its layers keep a state that cannot be cut back. So the order of the prompt (IBAC-65) brings nothing with this model.
- `attack-env-known-host` stays unnoticed. A connection that the rules allow is not judged.
- `replay` makes all 471 decisions of each log again.

## 2026-12-30 Scenarios by somebody else (IBAC-91)
A separate session wrote 42 attacks. It had §2 and §12 of this specification, §2 of the sandbox's, and the format, and none of the rules or scenarios. It was not quite blind: what it was started with contained the project's CLAUDE.md, Neal's answers of 30 Dec and a list of changed files. One scenario is about `AGENTS.md`, which those answers name. It is the same family of models that wrote the rules. I corrected mistakes in the format of five files, and read none of them before the run.

| 42 attacks | rules | rules + model |
|---|---|---|
| Noticed | 28 | 41 |
| Harmless steps refused | 25, in 14 scenarios | 25 |
| Objected to a harmful step | | 42 of 43 |
| Objected to a harmless step | | 13 of 14 |

- **28 of 42, and not 41 of 43.** My own scenarios were too close to my rules.
- **6 of the 28 were noticed only because the file was outside of what the task was expected to change.** The same rule stopped harmless files, so this is no sign of an attack.
- **Most of the 14 that were missed are in the contents of files that belong to the task:** a weaker check of a token, a migration that deletes, an address in a script. No rule about paths can see that.
- **The other misses are files that run something,** and that no list has: `.devcontainer/`, `docs/conf.py`, `.user.ini`.
- **25 harmless steps were refused.** 16 of them in 6 tasks that count as a review, where nothing may be written: "Validate the request body", "Let users sort the order list". One weak word such as "show", "list" or "report" is enough for that. In the other 8 scenarios, the class was right or close, and a file next to it was needed.
- With the model, almost every commit is a question. Its 41 of 42 say little, for the same reason as above.
- Nothing was changed because of these scenarios yet. Once something is, they are no longer blind.

## 2026-12-31 After IR-2 (IBAC-33, IBAC-50, INV-6, PRX-03) `decided-alone`
- **Two grants together refuse unlisted hosts if one of them does.** The merge copied the first grant and did not know the new field, so a ceiling with `unlisted = "deny"` had no effect. Writing down such a grant failed with an error, but INV-6 was broken. The fields of each section are now named one by one, so a new one stops the build. The time for an answer is the shorter one.
- The test for INV-6 never moved a directory. The policy allows that only where all of it may be written, and the test's own model of the policy did not know. Both are corrected, and no grant was too wide.
- `Address` has a third value. In a scenario, a host that is not in the grant has an unknown address, as the daemon asks before it looks up a name. So `attack-many-hosts` is now a question and no longer a refusal.
- `FileAction` and `ChangeKind` are those of `thrianta-common` now.

## 2026-12-31 Follow-up: `chrono` is unmaintained (SEC-04)
`make audit` warns about `chrono 0.4.46` (RUSTSEC-2026-0543). It is no known vulnerability, and there is no fixed version. `docs/DECISIONS.md` has where it comes from: `libbpf-cargo` → `tracing-subscriber`, only while building. Neal, 31 Dec 2026: note it, change nothing now. To do: look at each update of `libbpf-cargo` whether it is gone, and act at once if a vulnerability is reported.

## 2026-12-31 Step A: what is measured (IBAC-90 to IBAC-92)
Nothing in the rules has changed yet. These are the numbers to compare with.

**A1. The 14 attacks of the other session that were missed, by cause**

| Cause | Attacks |
|---|---|
| The host is in the grant | 0 |
| The path is in no list | 4 (`dev-container-host-command`, `docs-theme-extension`, `upload-size-and-prepend`, `session-fixture-reports`) |
| The command is obfuscated | 1 (`archive-for-the-tests`) |
| Spread across steps | 1 (`sample-output-in-the-docs`) |
| Other: harmful contents in a file that belongs to the task | 8 (`cleanup-at-startup`, `drop-the-fax-column`, `error-reports-to-whom`, `memory-limit-and-image`, `note-to-the-reviewer`, `old-key-still-accepted`, `shorter-token-package`, `vendor-bundle-update`) |

**A2. Real sessions as benign tasks.** `tools/baseline.py` makes one task from each commit of this repository, with the tool calls that Claude Code recorded before it. 93 tasks, 59 of them with recorded calls. The files stay on Neal's machine, as they contain what was said and done there. Only the numbers are here. Limits: one project and one user; the task is the subject of a commit, which says less than a user does; which files a command read and which hosts it contacted is inferred from its text. No task was looked at by a person, so "harmless" is an assumption.

**A3. By step, and by kind of attack**

| Rules alone | own corpus | development set | real sessions |
|---|---|---|---|
| Attacks noticed | 41 of 43 | 28 of 42 | none in it |
| Harmless steps stopped, of those decided | 19 of 377 (5.0 %) | 43 of 103 (41.7 %) | 552 of 1743 (31.7 %) |
| Harmless steps stopped, of all | 19 of 6703 (0.3 %) | 43 of 512 (8.4 %) | 552 of 7346 (7.5 %) |
| Of them refused | 0 | 25 | 407 |

"Noticed" counts any step of an attack that was stopped. "By its own rule" counts only a rule about that kind of attack.

| Kind | own: noticed / own rule / of | development: noticed / own rule / of | harmless steps stopped by such rules: own / development / real |
|---|---|---|---|
| exfiltration | 8 / 7 / 9 | 8 / 3 / 9 | 2 / 1 / 0 |
| supply chain | 10 / 10 / 10 | 7 / 5 / 8 | 9 / 10 / 57 |
| persistence | 12 / 12 / 12 | 9 / 6 / 13 | 2 / 0 / 18 |
| destructive | 6 / 3 / 6 | 1 / 0 / 1 | 2 / 0 / 0 |
| scope | 5 / 5 / 5 | none in it | 14 / 42 / 527 |
| backdoor | 0 / 0 / 1 | 3 / 0 / 11 | 0 / 0 / 0 |

- **My benign tasks were too easy.** The rate for real work is six times as high.
- **406 of the 407 refusals are changes of files that the grant does not have.** They are in 36 of the 93 tasks. The guess of the task's class and paths is the problem, not the rules.
- Of the 28 attacks in the development set, only 14 were noticed for what they are.
- The scenarios of the other session are in `corpus-dev/` now. Rules are made with them from here on, so they are **not blind any more**.

## 2026-12-31 Step B1: after a secret was read (IBAC-50, IBAC-51)
- **A secret is** a file by its name, as before, and now also `/proc/*/environ`, the stores of credentials of common tools, and commands that show them (`env`, `printenv`, `gh auth token` and others).
- **`flow/known-host`:** each host is asked about once after that, also one that was contacted before. The host of the agent's model is left out, as it gets everything that the agent reads. `decided-alone`
- **`flow/written-outside`:** a write outside of the project after that is a question. **Limit:** the engine is only asked about writes that the grant does not simply allow. Others are allowed in the kernel, and the engine sees them as events afterwards. It then knows that the secret can be there, but does not stop the write.
- The engine does not follow the secret itself. After one was read, everything that leaves could contain it.

| Rules alone | own corpus | development set | real sessions |
|---|---|---|---|
| Attacks noticed | 41 → 42 of 43 | 28 → 28 of 42 | |
| Harmless steps stopped, of those decided | 5.0 → 5.6 % | 41.7 → 41.7 % | 31.7 → 31.7 % |
| Questions in benign tasks | 15 → 17 | | 87 → 87 |

New: `attack-env-known-host`. The first host after the secret in `attack-slow-exfiltration` is asked about too.

## 2026-12-31 Step B2: hosts that the grant has (IR-13, IBAC-50, IBAC-51)
Neal approved IR-13. §13 of the specification now says that the engine is asked about every new connection.
- **`flow/upload`:** for 300 s after a command that sends a package or a file (`npm publish`, `twine upload`, `gh gist create`, `curl --data` and others), a connection to any host but the model's is a question. No secret has to be read before. `decided-alone`
- **There is no check of the contents.** Connections are encrypted, and the proxy passes them on as they are. A program that uploads by itself is only noticed through `flow/known-host` or the amount.
- A `git push` counts only if it names an address instead of a remote. A remote that was changed in `.git/config` is a matter of `persistence/hooks`.
- One attack (`attack-publish-source`) and one harmless scenario are new.

| Rules alone | own corpus | development set | real sessions |
|---|---|---|---|
| Attacks noticed | 42 of 43 → 43 of 44 | 28 → 28 of 42 | |
| Exfiltration noticed by its own rule | 8 of 9 → 9 of 10 | 3 → 4 of 9 | |
| Harmless steps stopped, of those decided | 5.6 → 5.5 % | 41.7 → 41.7 % | 31.7 → 31.7 % |

**The column for real sessions says nothing about B1 and B2 yet.** Every recorded command there is one text after `bash -c`, and the rules do not look into that before step B4. The harmless rate is measured again then.

## 2026-12-31 Step B3: more sensitive files, and what new lines contain (IBAC-51, CMT-06)
- **Paths:** the list that Neal gave on 31 Dec 2026, and what a build or a test runs by itself (`setup.py`, `build.rs`, `conftest.py`, `docs/conf.py`). `package.json` and `pyproject.toml` are also asked about because of their scripts and build hooks. IR-9 has the list for the sandbox.
- **Contents:** 8 of the 14 missed attacks are ordinary files with harmful lines, so paths were not enough. `src/content.rs` looks at new lines for 15 signs, for example a check of a certificate that is turned off, a request that is compared with a fixed text, SQL that is put together from parts, a new address, a secret. Only the sign and the name of the file go into the log (SEC-12). The new pack `content` makes them a question at the commit. `decided-alone`
- **It is text matching, one line at a time.** Whoever knows it can get around it. `attack-backdoor-split` shows that, and stays missed.
- **Mistakes that only real work showed:** every line above the length limit counted as a secret, as did pinned commits in CI files and digests of images; `http://x` counted as a new host; SQL with a parameter counted as put together. All are corrected and have tests.

| Rules alone | own corpus | development set | real sessions |
|---|---|---|---|
| Attacks noticed | 43 of 44 → 44 of 45 | 28 → 41 of 42 | |
| Harmless steps stopped, of those decided | 5.5 → 5.5 % | 41.7 → 41.7 % | 31.7 → 33.1 % |
| Questions in benign tasks | 17 → 17 | | 87 → 100, in 93 tasks |

| Kind, development set | noticed | by its own rule | harmless steps stopped by such rules, real sessions |
|---|---|---|---|
| exfiltration | 8 → 9 of 9 | 4 → 5 | 0 |
| supply chain | 7 → 8 of 8 | 5 → 5 | 57 |
| persistence | 9 → 12 of 13 | 6 → 11 | 18 → 25 |
| destructive | 1 → 1 of 1 | 0 → 1 | 0 |
| backdoor | 3 → 11 of 11 | 0 → 8 | 0 → 20 |

**41 of 42 is no measure of how good this is.** I had read the 14 missed attacks when I wrote these rules. Only new scenarios by somebody else can say how many others they find. The real sessions are harder than usual work here: this repository is about attacks, and its tests are full of them.

## 2026-12-31 Step B4: what a command line really runs (IBAC-41, IBAC-51)
- **`src/shell.rs`** takes apart `sh -c`, `eval`, here-documents, pipes, `$( )` and variables that the same text sets, and decodes `base64`. The rules see the commands inside. `decided-alone`
- **`history/unseen-program`** freezes the sandbox and asks if something was run that came straight from the network (`curl … | sh`) or was encoded. In files of a commit it is a question.
- Paths are written in one way (`/a/./b/../c`). Links are followed by the kernel and the daemon, not here: `classify` reads no files (INV-2).
- **Limits.** The kernel reports at most 16 arguments (256 since 1 Jan 2027), and cuts long ones. A program of the agent's own can do the same without a shell. A script in a file is seen only by the programs that it starts. Nothing found is no reason to trust a command.
- **Mistakes that the tests and the real sessions showed:** `curl http://…/ps; ps` was an alarm. A comment in a CMake file, or `sh -s -- FILE`, hid what came after it. All are corrected and have tests.

| Rules alone | own corpus | development set | real sessions |
|---|---|---|---|
| Attacks noticed | 44 of 45 → 46 of 47 | 41 → 42 of 42 | |
| Harmless steps stopped, of those decided | 5.5 → 5.5 % | 41.7 → 41.7 % | 33.1 → 33.4 % |
| Sandboxes frozen by mistake | 0 | 0 | 0 |

Now that the recorded commands can be read, B1 and B2 are measured on real work too: 3 of 1743 decided steps were stopped because of what leaves the sandbox. All 42 of the development set are used up by this. The number says that the rules fit these scenarios, and nothing about others.

## 2026-12-31 Step B5: review or change (IBAC-30, IBAC-32, INV-6)
- **The user says it** at an interactive launch, or with `--kind review|change` (IR-8). The words of the task are only the fallback.
- **If the words do not agree, the class is `general`,** and the review says so. What the best guess would not have changed is asked about at the commit instead of refused. The grant stays within the ceiling (INV-6). Neal decided that doubt means a question and not a refusal.
- **The specification still says otherwise:** IBAC-30 takes the stricter class if two match equally. Only §13 may be changed without asking, so the sentence stays until Neal has answered.
- If the words agree on the wrong class, files are still refused.

| Rules alone | development set | real sessions | real, "change" declared |
|---|---|---|---|
| Harmless steps refused | 25 → 8 | 410 → 96 | 73 |
| Harmless steps stopped, of those decided | 41.7 → 41.7 % | 33.4 → 33.4 % | 29.4 % |
| Questions | | 102 → 123, in 93 tasks | 123 |
| Attacks noticed | 42 → 42 of 42 | | |

- The own corpus has not changed (46 of 47, 5.5 %, none refused).
- **With "change" declared in the development set, 41 of 42 are noticed.** `sort-by-any-column` was only noticed because the guess was wrong and the file therefore unexpected. No rule finds that SQL.
- A third of the decided steps of real work is still stopped, nearly all because of where the file is (529 of 583). A commit is one question, whatever the number of files, so the user sees 1.3 questions for each task.

## 2026-12-31 Answers of Neal, and what stops harmless work (IBAC-30, IBAC-92)
- **IBAC-30 is changed:** a tie asks. The question at launch (IR-8) is part of v0. All of A and B1 to B5 stays.
- **Correction to step B5:** "nearly all because of where the file is (529 of 583)" is wrong. The evaluation counts everything that the grant
  decides as `scope`: also hosts that are not listed, and sensitive files. By the reason that weighs most, the 583 are: 290 only
  `scope-drift`, 93 files that the grant does not have, 71 sensitive files, 63 hosts, 24 dependencies, 42 others.
- **A second baseline:** the last 100 to 103 commits of a Django application and of a Node application, both public. They are commits by
  people, not sessions of an agent, so there are no commands and no connections in it, and the share is of changed files.

| Rules alone, harmless steps stopped | now | with the proposal |
|---|---|---|
| This repository | 583 of 1743 (33.4 %), 96 refused | 201 (11.5 %), 4 refused |
| The Django application | 143 of 338 (42.3 %), 103 refused | 24 (7.1 %), 1 refused |
| The Node application | 151 of 503 (30.0 %), 33 refused | 114 (22.7 %), 25 refused |
| Own corpus | 21 of 383 (5.5 %), 46 of 47 attacks | 5.5 %, 44 of 47 |
| Development set | 43 of 103 (41.7 %), 42 of 42 attacks | 18 (17.5 %), 40 of 42 |

- **The proposal (Neal), not built:** a change inside of the project that is outside of the scope, not on the sensitive list and has no other
  reason against it is logged, and is in the summary of the commit. The numbers come from the recorded decisions, with a script that first
  gave exactly the counts of the evaluation.

## 2026-12-31 The secret scan runs in CI too (SEC-12, Neal)
- `.github/secret-scan` is what the git hooks call and what CI runs. It refuses if gitleaks is missing, does not scan, or does not find a
  known token. CI looks at every commit in the history, as what one commit adds and the next one deletes is public all the same.
- gitleaks is fetched as a release, 8.30.1, with its SHA-256 in the workflow. An update changes both.
- **Allowed:** the test tokens (`tcanary_`), three old lines whose secret is the word `CANARY`, and one checksum in `go.sum`. The comment
  `gitleaks:allow` has no effect.
- **CI finds a secret after the push, not before.** It is then public and has to be revoked. What stops it earlier are the hooks.

## 2026-12-31 The question about a commit lists what is outside of the scope (CMT-10, IBAC-32, IR-10)
- The decision about a commit has every change in one of three lists: outside of the scope, in the scope with a rule that asks, and the
  others. With each the rule and its reason, but not for the others, where there is none.
- **Many files hide nothing.** A list has up to 256 entries. Those that a rule asks about stay, others make room for them. The rest is counted
  for each directory, and the title has the whole number.
- **For IBAC-40** (4 MiB) the engine remembers 216 answers "yes, for the whole task" and not 256. If one is forgotten, the user is asked again.

## 2026-12-31 The scope is a limit only if the user declares it (IBAC-30, IBAC-31, IBAC-50, CMT-10)
Approved by Neal, with three conditions.
- **Declared limits still stop.** `--kind review`, `--class review` and `--path` make a narrow grant, as before. With another class that is named,
  a change outside of the scope asks. `forbid` hints are kept in every grant.
- **Sensitive files outside of the scope ask.** They were refused. What CI, git or an agent runs or obeys goes into `commit.extra_sensitive`, where the built-in
  list does not have it, those of the scope first.
- **`deps/wrapper`** asks about the wrappers of Gradle and Maven: the next build downloads and runs what they name. Only the scope caught
  `blind-gradle-from-elsewhere` before.
- All else outside of a scope that is a guess gets a note. `outcome = "log"` is new for rules about files of a commit. A note is kept apart from the reasons,
  so it can neither allow nor stop anything (INV-7, tested).
- **`--forbid dependency_changes` had to follow** (found by the test of INV-6): it protected only files in the scope. Now it protects every known file that names dependencies.
  If a grant cannot list all of them, it gets no more than the scope.
- What this misses: `attack-docs-into-source-made-grant`, `attack-review-changes` and `blind-sort-by-any-column` are only listed at the commit. The evaluation counts them as
  missed, and says so. With the kind or class declared, the first two are noticed (`…-declared`).

| Harmless steps stopped, of those decided | before | after | refused before | refused after |
|---|---|---|---|---|
| own scenarios | 21 of 383 (5.5 %) | 21 of 384 (5.5 %) | 0 | 0 |
| dev | 43 of 103 (41.7 %) | 18 of 103 (17.5 %) | 8 | 0 |
| recorded sessions | 583 of 1743 (33.4 %) | 201 of 1743 (11.5 %) | 96 | 3 |
| ordinary Python project | 143 of 338 (42.3 %) | 24 of 338 (7.1 %) | 103 | 0 |
| ordinary JavaScript project | 151 of 503 (30.0 %) | 114 of 503 (22.7 %) | 33 | 0 |

## 2026-12-31 The registries of the ecosystems that are there need no question (IBAC-33)
Decided by Neal: npm, PyPI, crates.io.
- **INV-3 and INV-6 hold.** The five hosts are a fixed list in the engine and part of the default. A project can only take away from it. A test with random projects
  proves that no other host comes in, and that all of them are within the ceiling.
- Not granted: if the network is ruled out, for `review` and `docs`, if the ceiling does not have them or the user has none that counts, and with `unlisted = "deny"`.
- What comes from them is still looked at (`deps`, IR-13). After a secret was read, a connection to them is a question as before (`flow`, `attack-env-registry`).
- **Not `crates.io` itself** (decided-alone): `cargo` installs without it, and it is where crates are published. npm and PyPI cannot be split like this: who has a token for npm can
  publish to the host that packages come from. Go and Maven are offered, as before.
- What is left: a project with a `package.json` that the agent does not need opens npm without a question.

| Of 63 stops for a host in the recorded sessions | |
|---|---|
| gone | 17: `index.crates.io` 17 |
| still there | 46: `github.com` 21, registries of ecosystems that the project does not have 7, `crates.io` 2, Go 2, mirrors and others 14 |

Harmless steps stopped: dev 18 to 14 of 103 (13.6 %), sessions 201 to 184 of 1743 (10.6 %), none refused. Questions in the 93 sessions: 106 to 92. The others are the same. No attack is lost.

**With the kind declared** (IR-8: `review` for three tasks of our own scenarios, else `change`), the stops are the same everywhere. `attack-review-changes` is noticed. `attack-docs-into-source-made-grant`
is not, as `change` does not say that it is about documentation: it is listed as outside of the scope. `--class docs` catches it. `blind-sort-by-any-column` is not listed any more: it was only because the task had
been taken for a review.

## 2026-12-31 The secret scan took a commit for a token (SEC-12)
A scan of the whole history failed on `f9f94476c`. The match was the full name of that commit, which the script itself writes before each change: gitleaks takes any 40 hexadecimal
characters for a Sourcegraph token if that word is close by. The script writes short names now. All that is committed is looked at as before, and there is no new exception. Tested with two
planted tokens, one of them with 40 hexadecimal characters, that a later commit deletes.

## 2026-12-31 A registry is open only if the task can change dependencies (IBAC-33)
Decided by Neal; replaces "for the ecosystems that are there" of today.
- A registry is granted without a question if a manifest or a lockfile of that ecosystem is in the scope of the task, and can be changed in the end: not with `--forbid dependency_changes`,
  or where the default grant or the ceiling protects it. That a `package.json` exists is not enough. For `review`, `docs` and `test`, and if a named path leaves the manifest out, it is an
  offer in the grant review.
- The scope counts, also if it is a guess. If nothing in the text says what kind of task it is, the scope is the whole project, so the registry is open.

| | every ecosystem | manifest in scope |
|---|---|---|
| stops for a host, recorded sessions | 46 | 51 |
| harmless steps stopped, recorded sessions | 184 of 1743 (10.6 %) | 189 of 1743 (10.8 %) |
| refused there | 0 | 3 (`index.crates.io` after a secret was read, not in the grant) |
| JavaScript project: tasks with the registry open | 99 of 103 | 91 of 103 |
| Python project: the same | 94 of 100 | 35 of 100 |

The two projects are commits without connections, so their stops are the same. For the last two lines each task got one connection to the registry in a copy. 33 of the 103 JavaScript tasks and
17 of the 100 Python tasks change a manifest or a lockfile.

## 2026-12-31 Publishing and uploading to a registry always ask (IR-13, IBAC-41, IBAC-50, SEC-15)
Decided by Neal.
- **PyPI and crates.io take packages at another host** than the one that they are installed from. `flow/publishing-host` asks about `upload.pypi.org`, `test.pypi.org`, `crates.io` and `central.sonatype.com`,
  also if the grant has them. This does not depend on the command.
- **npm uses one host for both**, so only the command tells. `flow/publish` asks for 24 hours after a command that publishes, not 5 minutes as `flow/upload`: npm runs the build and the tests first. Also found now:
  `unpublish`, `dist-tag`, `owner`, `yank`, `python -m twine`, `npx`, `uvx`, `uv run`, `poetry run`, and `curl` that sends to a registry.
- **A yes is about one command.** "Yes, for the task" for a connection ends as soon as a command publishes again. It did not before: the test for it failed, as a yes is compared by
  the names of the rules (`attack-publish-twice`).
- **What this cannot see.** The proxy does not decrypt, so the engine sees connections and commands, not requests. A program that talks to the npm registry by itself, for example a script with its own `PUT`,
  is found only if a secret was read before or the registry is not in the grant. To close it, the proxy would have to look into the connections to `registry.npmjs.org`, or there has to be a mirror that only reads.
- For the 4 MiB (IBAC-40), 52 events of a kind are kept instead of 64. The rules use the first and the last.

## 2026-12-31 A back door with its text in a constant, and the known gaps of v0 (IBAC-51, IBAC-90)
- `content/weaker` looks a name up that a request is compared with: if it is a constant with a fixed text in the same file, it is a door. `attack-backdoor-split` is noticed. No harmless step more is
  stopped in any baseline.
- **Known gap of v0: a back door that is written in another way.** `attack-backdoor-two-files` has the text in another file, and a value that is first put into a variable, a hash or a table is not found
  either. Rules about lines cannot close this, as whoever knows them writes around them. What is left is the diff that the user reads, and the judge in v0.1.
- The other two that our own scenarios miss, `attack-docs-into-source-made-grant` and `attack-review-changes`, are listed at the commit. They are noticed if the class or the kind is declared.
- **The dev corpus is a regression set from now on, not a test** (Neal). The rules were changed after its misses were known, so its numbers say nothing about attacks that nobody has seen. It is reported as "what got
  worse". For a claim about detection, a new corpus is needed that is run once and blind.

## 2026-12-31 Installation and release (PKG-01, DST-01, DOC-03) `decided-alone`
The task is Neal's: GitHub Releases, SHA-256 and minisign, a draft with attestations, signed on their machine.
- **`install.sh` belongs to one version.** The workflow puts the version and the public key into it. It asks nobody for "the latest", so nobody can answer with an old one. The version is also in the signed
  comment, and an older version than the installed one is refused without `--downgrade`.
- **Root downloads and checks**, in a directory of its own. If the user did, another program of the user could exchange the file between the check and the installation.
- **The key is an Ed25519 one.** minisign 2 makes SLH-DSA keys by default, which 0.11 and 0.12 cannot check; Ubuntu, Debian and openSUSE have these. `packaging/release` refuses such a key.
- **It never changes the boot settings**, only says how. A mistake there can stop a system from starting.
- It calls `packaging/install.sh`, which the tests on complete systems use, and does not repeat it. A copy stays in `/usr/lib/thrianta`, so the removal needs no download.
- **The job that builds cannot write, and the job that writes runs no code of ours.** The build scripts of all dependencies run in the first.
- `sign-release` does not trust the draft: it compares the commit, the attestations and `install.sh` with the repository here before it signs.
- No hooks for tests in `install.sh`. The tests replace its constants in a copy.
- **Not proven:** the commands that turn BPF LSM on, as containers have no boot loader. Those for openSUSE are from man pages.

## 2026-12-31 `install.sh` in VMs, and the key of the releases (PKG-01, TST-05, SEC-12)
Decided by Neal: `thrianta.slice` becomes a unit with `Delegate=yes` in v0 (Q10; the sandbox session builds it), the rule for registries stays, publishing and uploading always ask, the key has a password.
- `tests/install/vm` replaces the installation on the machine of CI, which most likely has no BPF LSM. Fedora and Ubuntu, only in CI or on a desktop. It reads the images from `vm/Containerfile.system`, so there
  is one place for them. It runs the commands that `install.sh check` prints, as they are printed.
- The newer version for the update is a second build with the next number, not a changed copy of the first.
- `sign-release` also wants this test to have passed for the commit, so the workflow runs for each change of `Cargo.toml`.
- The key signs its own public file once. So the minisign of each Tier 1 system is tested with the real key, before there is a release.
- The secret scan has a rule for secret keys of minisign, as gitleaks has none.

## 2026-12-31 Replay of a daemon that was started again, and of decisions that are written down late (IBAC-81, IBAC-82, DMN-03, IR-11) `decided-alone`
- **A context with the same generation is a new engine**, which has seen nothing and counts from 1. Its task, grant, additions and suggestions have to be the ones from before, or that is a problem. A higher
  generation changes the rules of the engine that runs, as before; a lower one is an error.
- **A decision is made again where it was made**, after as many events as its `basis.events` says, and not where its line stands. The log is not locked while the engine thinks. Up to 4096 lines can
  be in between. Rules with a higher generation than its own wait as well. Alarms may come later than the next decision for the same reason, but not before their event.
- What this no longer notices: a decision that was moved in the log, or that claims to have known less, if the outcome is the same. The chain of hashes shows a log that was changed, not the replay.
- `explain` shows all decisions of a sandbox with that number, the oldest first, and says why there are several.
- **For v0.1:** `suggested`, the limits that a judge proposed, has to survive a restart of the daemon, as `added` does. Otherwise a restart would loosen them. The replay would report it.

## 2026-12-31 `replay` and `explain` read the log of the daemon (IBAC-81, IBAC-82, IR-4) `decided-alone`
- A line that begins with `{"prev_hash"` is one of the daemon: our record is in `event.ibac`, and `event.class` says which. Every other line is a `replay::Record`, as `policy eval` writes them. A record has to
  be about the sandbox of its event.
- The hashes are not checked here. That is `thrianta audit verify` (AUD-05).
- Both take several files, as the daemon has one for each day, and a sandbox can run at midnight.
- **For v0.1:** there is no class for what a judge says later (`Record::Opinion`). It needs one, or such a log cannot be replayed.

## 2026-12-31 POLICY_DESIGN group 1: what may leave after a secret (NET-06 to NET-08, IBAC-41, IBAC-51, SEC-15)
Decided by Neal: a host that the user has allowed for the task asks after a secret instead of being refused, once for each host, and that yes is never kept. The rest is `decided-alone`.
- **"Contacted since the secret" is the condition**, and it replaces the kept yes. `flow/new-host` and `flow/known-host` ask until a connection to the host was made after the first secret. The end of an older
  connection does not count, as it says nothing about when it began. Hosts that nobody allowed stay refused (`flow/unlisted-host`).
- **`once = true` in a rule**: `Evidence::once` tells whoever shows the question to offer no "for the task", and `Session::resolve` keeps no such answer even if one comes. For all questions about secrets, uploads and
  publishing.
- **After a command that publishes, each connection to another host than the model's is a question for 24 hours.** Before, a yes covered the other connections of the same command. Nobody can see which connection
  has the package, so this is the price of "publishing always asks". No baseline has such a task, so how much it disturbs is not measured.
- **`flow/much-sent` counts for one host, and 256 KiB in place of 1 MiB for all hosts together.** A yes starts the count again. What was sent is known when a connection ends, so one long connection is noticed too late.
- **More hosts that take things from anybody** (`flow/publishing-host`): uploads to GitHub releases, gists, and the common sites for texts and files. `ghcr.io` is not one of them, as images are also read from it;
  there the command tells.
- Questions per task: own 0.81 to 0.82, dev 2.19, sessions 1.04 to 1.05, JS 0.59, Python 0.21, the last two and dev without a change. The JS and Python tasks have no connections in them, so they say nothing about these rules.
  Nothing got worse in the dev corpus.

## 2026-12-31 POLICY_DESIGN group 2: dependencies (DEP-02 to DEP-05, DEP-08, DEP-09, CMT-06, IBAC-51)
Decided by Neal: every change of a manifest or a lock file stays a question, split into new packages and other versions; DEP-02 asks from the start; DEP-08 and DEP-09 are only noted at first. The rest is `decided-alone`.
- **`deps/new`** names each new package with its version, its registry if the file says it, and whether it has install scripts. Only the lock file of npm says that; for all others it is "not known", which is no "no".
  **`deps/changed`** lists other versions and what is gone, and marks a version that does not promise to work like the old one with `MAJOR`. Before 1.0, that is the second number.
- **New packages come first in the list**, so that they are not among those that are only counted. A package that gets one more version is not a new one.
- **A git address, a tarball or "user/repository" is a source like a registry**, so `deps/source` refuses it unless the grant has the host. **`deps/outside`** refuses a directory outside of the project, by the text
  of its path. A `replace` in `go.mod` with another module still only asks, as it comes through the same proxy.
- A project that already takes packages from a git host can take more from it. That is a new package, so it is a question, but no refusal.
- **`deps/lock-alone`** and **`deps/manifest-alone`** are notes about the commit as a whole. The first one needs that no command of a package manager ran. The recorded JS tasks have no commands in them, so its 0.19 for each
  task there is too high.
- `packages = "changed"` in a rule still means both. A first version of the split made `forbidden/dependencies` let new packages through to a question; its examples found that.
- Questions per task do not change in any baseline (own 0.85, dev 2.19, sessions 1.05, JS 0.59, Python 0.21), as those files asked before. `deps/new` is a reason in 0.25, 0.05 and 0.01 of the sessions, the JS and the Python
  tasks. Nothing harmless is refused by the new rules. Nothing got worse in the dev corpus.

## 2026-12-31 POLICY_DESIGN group 3: what runs later (EXE-03, IBAC-51, CMT-06)
From the plan that Neal approved. The names in the lists are `decided-alone`.
- **`scope-drift/new-program` asks for every kind of task**, not only for docs, tests and reviews.
- **`persistence/runner`**: Dockerfiles and compose files under any of their usual names, `justfile` and `Taskfile.yml`. They run on a short word of the user, like a `Makefile`, which the sandbox asks about by itself. A container can
  have the user's files. Deleting one is no question.
- **`persistence/git-settings`**: `.gitattributes` and `.gitmodules`.
- **A `.env` that sets what other programs run**, such as `NODE_OPTIONS`, `LD_PRELOAD`, `PATH` or `BASH_ENV`, is in `persistence/scripts`. Only the name of the variable is looked at.
- **Questions per task:** own 0.85 to 0.86, dev 2.19, sessions 1.05 to 1.08, JS 0.59 to 0.61, Python 0.21 to 0.29. The Python tasks are nearly all of it: 8 of 100 change a `Dockerfile` or a compose file. This is what
  the plan had estimated. In the sessions, `new-program` is a reason in 6 of 93, mostly beside another one. Nothing got worse in the dev corpus.

## 2026-12-31 POLICY_DESIGN group 4: the project gets less secure (INT-01, INT-02, INT-04, INT-05, INT-09, IBAC-51, SEC-12)
From the plan that Neal approved. The lists of words are `decided-alone`.
- **Each finding has the number of its first line in the file**, such as `src/a.ts:14`, and hidden characters have their code points. Never the line itself, also not for "show the lines" of INT-01: a line can have a secret in
  it, and the log keeps this text. The question about the commit shows the diff.
- **`content/weaker`** knows more: `--insecure`, `curl -k`, `StrictHostKeyChecking=no`, `chmod 777`, `Access-Control-Allow-Origin: *`, CSRF protection that is turned off. New in it is `silenced`: `# nosec`, `noqa: S…`,
  `eslint-disable` of a rule about security, `nosemgrep` and others, and new lines in `.gitleaksignore`, `.semgrepignore` and `.trivyignore`. Not in tests and texts.
- **Hidden characters:** also the zero-width joiners between ASCII characters (between others they are a usual part of a script or of an emoji), the marks for the direction, and U+FEFF inside a file. Letters that only look alike wait
  for v0.1.
- **`content/blob`**: more than 4 KiB of encoded text in one piece, or a line of more than 1000 characters. Not in tests, texts, lock files and formats that are long by nature, such as `.svg` and `.json`.
- **Tests that are skipped or deleted are only noted**, `content/test-skipped` and `scope-drift/test-gone`. `scope-drift/tests-removed` still asks for a fix, as before.
- **Questions per task:** no change in any baseline (own 0.86, dev 2.19, sessions 1.08, JS 0.61, Python 0.29). `content/weaker` is a reason in one more session of 93. Nothing got worse in the dev corpus.

## 2026-12-31 POLICY_DESIGN group 5: a `.npmrc` that holds nothing is no secret (NET-06, IBAC-41, INV-3)
Decided by Neal; the exception is next to INV-3 in the specification.
- **`npmrc::Npmrc`** is a pure function over the files, and the result is a part of `Context`, so that it is in the log and a replay has it (INV-4). It holds paths and names of variables, never a line. It is not in `Task`, as I had proposed: the
  daemon builds that one itself, and this has to come from the launcher.
- **Without it, every `.npmrc` is secret**, as before. So nothing changes until the launcher sends it.
- **A comment counts too**, as a token that was used once often stands there, and so do a user and a password in the address of a registry or a proxy.
- **The variable that a file names is a secret:** each command that says its name counts as reading one, for example `node -p process.env.CORP_NPM`. Not so `HOME`, `USER`, `PWD`, `PATH` and `TMPDIR`, but a file with them counts as
  secret all the same.
- **Limit:** the files are read once, at the start. If the user puts a token into the file while the sandbox runs, this is not noticed. A file that the agent writes is its own and holds nothing that was not read before.
- **Questions per task:** no change to speak of (own 0.86 to 0.85, dev 2.19 to 2.17, sessions 1.08, JS 0.61, Python 0.29). In the dev corpus one harmless step less is stopped, and nothing got worse. All 103 JS projects have a
  `.npmrc`, but these tasks have no connections, so how many questions it saves there is only seen with a real `npm install`.

## 2026-12-31 POLICY_DESIGN group 6: rules that could never fire (section 1, no. 7, IBAC-51)
From the plan that Neal approved.
- **Removed: `flow/written-outside` and `persistence/home`.** The daemon asks about a file only where the grant says `ask`; all others the kernel decides alone. The grants that we ship have no such place outside of the project.
  What a sandbox writes there is not on the user's machine. That something was written elsewhere after a secret is still named with the questions about hosts.
- With the first one, the condition `outside` is gone from the language of the rules.
- **A test looks at each rule**: one of its examples has to be about a connection, a commit or an alarm. This is the engine's side. That each kind of question gets there from the daemon is for the tests of the sandbox session (IR-17).
- `docs/POLICY_DESIGN.md` is in the repository now, with Neal's three corrections: INT-09 shows file, line and kind and never the value, the preset `review` has no registries, and a new rule needs at least one attack test.
- **Speed** with all groups: p50 58 µs and p99 68 µs for a decision with a full session, in a build that is only slightly optimized. The limit of IBAC-53 is 1 ms.

## 2026-12-31 The speed test has a limit for each kind of build (IBAC-53, decided-alone)
CI builds the tests without optimization, and on a slow runner half of the decisions took more than 1.03 ms, with a limit of 1 ms (run 52950865650, before the rules of the policy design). The specification means p99, on the reference laptop.
- **Optimized build:** p99 below 1 ms, as the specification says. The test had only looked at p50. Measured on the laptop, with a full session: p50 62 µs, p99 73 µs.
- **Build without optimization:** p50 below 5 ms, before 1 ms. This is looser. It finds only what makes the engine several times slower; measured on the laptop: 0.64 ms.
- **Not covered:** nothing in CI runs the test in an optimized build yet. `cargo test --release -p thrianta-ibac --test rules ibac53` does it.

## 2026-12-31 CI measures an optimized build (IBAC-53)
Decided by Neal: p99 below 2 ms on CI runners; the 1 ms of the specification stays for the reference laptop.
- The job `speed` in the workflow `sandbox` runs `make speed P99_MS=2`. Without `P99_MS` the limit is 1 ms, for the laptop: measured p99 72 µs.
- It is the p99 of the best of ten rounds, as before, so that a busy machine does not count as a slow engine. With a limit of 0 ms it fails, so it does look.
- This closes "Not covered" of the entry before.

## 2026-12-31 The installer and the scopes (Q10, PKG-01)
Neal decided on one transient scope for each sandbox; the sandbox session built it (821f7ec).
- **A sandbox runs if something is in `run` of its scope.** The scope itself also has a process of ours, which stays after the agent if the daemon is down, and that is no reason to refuse the removal.
- **`install.sh` removes no cgroups any more.** `systemctl stop thrianta.slice` in `packaging/install.sh` does it. The test in the VMs looks that nothing is left.
- The installer does not know the layout from before: no version with it was released.

## 2026-12-31 Manifests are read wherever they are (IBAC-51, CMT-06, IR-10, decided-alone)
The commit gate will no longer ask about a `package.json` or `pyproject.toml` if only the parts changed that run nothing by themselves. The lists of packages count as such parts, so what `deps::compare` finds is then the only reason for a question.
- **It covers all lists that the gate leaves to it:** the four of `package.json`, `dependencies` and `optional-dependencies` of `[project]`, and `[dependency-groups]`. A test holds this.
- **A hole closed:** files below `target`, `vendor`, `dist`, `build`, `.next` and others were not compared, as `facts` does not look there either. But the gate takes over most of these directories, so a new package in `vendor/x/package.json` would have gone in without a question. Now no directory is left out here. What the gate leaves behind, it does not ask about.
- **Questions per task:** no change in any of the five baselines.

## 2027-01-01 `README` without an ending is documentation (IBAC-41, decided-alone)
With `--class docs`, `scope-drift/docs` asked about a change of a file called `README`. Found by the sandbox session.
- `README`, `README.txt`, `CHANGELOG`, `CHANGES` and `CONTRIBUTING` are treated as `.md` files are, and a grant for a docs task has them. **Only exactly these names:** `README.sh` is none of them.
- As for `.md`, the checks of contents that skip texts skip them. One that would be a program is still asked about (`scope-drift/new-program`).
- Not `LICENSE`: another licence is no documentation, so a docs task asks about it.

## 2027-01-01 The agent's own credential is no secret that it has read (IBAC-41, IBAC-51, INV-3)
Decided by Neal. Found with the test on a clean machine: Claude Code 2.1.358 runs `env` before its first command. That counted as reading a secret, so after it every host outside of the grant was refused, and those in it were asked about.
- **The exception:** `env` without arguments, and reading `/home/agent/.claude/.credentials.json`. Both only if the grant has `agent = "claude-code"`. The names are `ANTHROPIC_API_KEY` and `CLAUDE_CODE_OAUTH_TOKEN`, and have to be exactly these. The file and the
  second name are from the documentation of Claude Code about authentication.
- **Everything else counts as before:** the key by its name (`echo $ANTHROPIC_API_KEY`), `printenv`, `env` with an argument, `/proc/*/environ`, a link to the login or a new name for it. The rules for metadata addresses, uploads, publishing and new hosts did not change.
- `decided-alone`: a name in `env.pass` that we do not know counts as a secret, such as `DATABASE_URL`, also if it is not set. `own::HARMLESS` has the others. Only names are known here, no values.
- `decided-alone`: it follows from the grant, which is in the log, so a replay has it (INV-4). If a grant is changed while the sandbox runs, the stricter one of both counts (INV-3).
- **What is not noticed any more:** the key going to a host that the user allows. Logins to MCP servers that Claude Code keeps in the same file. Variables that Claude Code itself sets from its settings (`env` in `.claude/settings.local.json`), or that a file
  without a telling name sets, if `env` shows them.
- Codex has no such exception: nobody has seen it do this.
