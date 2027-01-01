# Thrianta IBAC Engine — Specification

Version 0.2 · 30 Dec 2026 · Status: I0 to I3 built. 0.2 has Neal's decisions of 30 Dec 2026: IBAC-32, 34, 60, 60a, 62, 64, 65, 70, 80, 92

Keywords MUST / SHOULD / MAY follow RFC 2119. Requirement IDs (`IBAC-xx`) are referenced in code, tests and commits, as in the sandbox spec.

---

## 0. Purpose

The IBAC (intent-based access control) engine decides whether what an agent does fits the task the user declared. It has two layers:

1. **Deterministic layer (authoritative).** It turns the declared task into a minimal grant, and decides slow-path requests (asks, unlisted egress, commit changes) with rules that are pure, explainable and replayable.
2. **Inference layer (advisory, tighten-only).** A local model compares actions with the declared intent. It can turn an allow into an ask, or add deny/ask rules. It can never make anything more permissive.

The engine sits on top of the sandbox. The sandbox's kernel enforcement, TaskGrant format and Cedar policy sets (SANDBOX_SPEC §7) stay as they are. The engine produces grants and decides the requests the kernel already sends to userspace.

### 0.1 Non-goals
- No kernel code, and no new enforcement mechanism.
- No model training or fine-tuning.
- No cloud inference by default.
- No decisions on the kernel hot path. The kernel never waits for this engine.

---

## 1. Terms

| Term | Meaning |
|---|---|
| Intent | The task the user declared, captured outside the sandbox. |
| Claimed intent | Prompts or tool-call descriptions reported from inside the sandbox. Untrusted. |
| Facts | What deterministic detectors found in the project snapshot and the agent profile. |
| Task class | Category of the task (`fix`, `feature`, `refactor`, `test`, `docs`, `deps`, `review`, `general`). |
| Ceiling | The user's maximum grant. Nothing synthesized may exceed it. |
| Request | A slow-path decision the sandbox asks for: ask resolution, egress to an unlisted host, a commit change, a policy change. |
| D0 | The deterministic layer's decision. |
| Verdict | The model's output for one request. |
| Final | The combined decision: the strictest of D0 and the effect of the verdict. |
| Evidence | Everything needed to explain and replay one decision. |

---

## 2. Trust model and invariants

| Source | Trust |
|---|---|
| Intent declared by the user via CLI, outside the sandbox | Authoritative |
| Ceiling file, owned by the user | Authoritative |
| Kernel and proxy events | Ground truth of what happened |
| Agent-reported events (intent socket) | Untrusted claims |
| Project files (read to derive facts) | Untrusted content |
| Agent profile from discovery (Go) | Trusted source, but validated as input |
| Model output | Untrusted. Its inputs may contain injected text. |

Invariants. Each one has property tests.

- **INV-1 Tighten-only.** No path exists from model output to a more permissive final decision, grant or rule set.
- **INV-2 Determinism.** The deterministic layer is a pure function of its inputs: no clock reads (time is passed in), no randomness, no I/O. The same input gives byte-identical output.
- **INV-3 No widening from the sandbox.** Agent-reported data and project content never widen a grant or a decision.
  - *Exception: `.npmrc` in the user's project* (Neal, 31 Dec 2026). By its name it is a secret, and npm reads it on each run. Whoever starts the sandbox reads it before the agent runs, and it is no secret if it holds neither a credential line (`_auth`, `_authToken`, `_password`, any `//host/:` entry, a token or a password in an address) nor a reference to a variable such as `${NPM_TOKEN}`. If it names a variable, that variable is treated as a secret too. What cannot be read, what is not in the list, and every `.npmrc` anywhere else stays secret, and a later context can only make a file secret, never the other way.
- **INV-4 Replayable.** Every decision can be recomputed from its evidence record. Recorded judge output stands in for the model.
- **INV-5 Model failure changes nothing.** A timeout, error or unparseable output equals `unsure`, which leaves D0 unchanged, unless strict judge mode is configured (then `unsure` → ask).
- **INV-6 Ceiling.** Every synthesized or amended grant is a subset of the ceiling.
- **INV-7 Monotonic rules.** Adding a deny or ask rule never makes any decision more permissive.

---

## 3. Architecture

```
 intent (CLI)        snapshot (read-only)        agent profile (discovery, JSON)
     │                      │                              │
     ▼                      ▼                              ▼
 ┌──────────────── Grant synthesizer (deterministic) ────────────────┐
 │ task classifier + project detectors + class templates → baseline  │
 │ baseline ∩ ceiling ∩ agent default → proposed grant + explanation │
 └──────────────┬─────────────────────────────────────────────────────┘
                │ optional: judge proposes removals / ask additions (validated subset)
                ▼
        grant review (CLI, diff + explanation) → TaskGrant → sandbox

 runtime
 events (kernel, proxy, agent claims) ──► session state (bounded, per sandbox)
 slow-path request ──► deterministic decider ──► D0 ──┐
                                                       ├──► combiner (strictest) ──► final ──► evidence
                       judge (timeout, schema) ──► V ─┘
 continuous review: rule packs + judge over the event stream ──► TightenPolicy / freeze
```

### 3.1 Components and placement

| Component | Where | Privilege |
|---|---|---|
| `thrianta-ibac` crate (classifier, detectors, synthesizer, session, rules, decider, combiner, evidence, replay, eval) | Library used by `thriantad` and the CLI | Runs in the daemon only for decisions; detectors run in the unprivileged CLI/launcher |
| `thrianta-judge` | Separate unprivileged process, system user `thrianta-judge` | No capabilities; network only to the configured inference endpoint |
| CLI subcommands | `thrianta-sandbox policy synth|explain|replay|eval` and `task amend` | Invoking user |

- **IBAC-01** Project detectors run outside the root daemon (in the launcher or CLI as the invoking user). The daemon never parses project files.
- **IBAC-02** The judge never runs inside `thriantad`. Daemon ↔ judge over a unix socket with the same framing as SANDBOX_SPEC §8.

---

## 4. Repository layout

```
crates/thrianta-ibac/
  src/intent.rs        intent record, amendments
  src/facts/           detectors (node, rust, python, go, java, monorepo, ci, hooks, registries)
  src/classify.rs      task classifier
  src/synth.rs         templates, ceiling intersection, explanation
  src/session.rs       per-sandbox bounded state
  src/rules/           rule packs (declarative) + loader
  src/decide.rs        deterministic decider
  src/judge/           trait, NullJudge, OpenAI-compatible client, prompt template, output parser
  src/combine.rs       combiner
  src/evidence.rs      evidence records
  src/replay.rs        replay and explain
  src/eval.rs          scenario runner and metrics
  rules/*.toml         shipped rule packs, versioned
  prompts/judge-v1.txt prompt template, versioned
  tests/               property tests, golden tests, scenario corpus
crates/thrianta-judge/ unprivileged judge process
docs/IBAC_ENGINE_SPEC.md
docs/IBAC_DECISIONS.md
docs/INTERFACE_REQUESTS.md   requested changes to shared crates
```

- **IBAC-03** The engine depends on `thrianta-common` (events, decisions) and `thrianta-policy` (TaskGrant, Cedar compile). It MUST NOT edit those crates directly. Changes are requested in `docs/INTERFACE_REQUESTS.md` and made by the sandbox track as separate commits.

---

## 5. Intent

- **IBAC-10** Intent is declared outside the sandbox: `thrianta-sandbox run --task "<text>"` or `--task-file <path>`. Intent text max 4 KiB, stored with the sandbox state and hashed into every evidence record.
- **IBAC-11** Intent record fields: `text`, `declared_at`, `uid`, and optional structured hints: `paths[]` (in-project paths), `hosts[]`, `forbid[]` (from a fixed vocabulary: `network`, `dependency_changes`, `deletes`, `ci_changes`, `git_history_rewrite`), and `class` (an explicit task class overrides the classifier).
- **IBAC-12** Amendments only from outside: `thrianta-sandbox task amend <sandbox> --task ... | --add-path ... | --add-host ...`. Each amendment re-runs synthesis. Any widening is shown as a grant diff and needs confirmation. Every amendment is audited.
- **IBAC-13** Claimed intent (for example Claude Code's prompt hook, reported over the intent socket) is stored as `claimed_intent` with `source = agent_reported`. It is used only as judge context, never as authority. The judge input labels it untrusted.

---

## 6. Facts (deterministic detectors)

- **IBAC-20** Detectors read the snapshot through `openat2` with the sandbox's RESOLVE_* flags, never follow symlinks, and are bounded: max 20,000 entries walked, max 1 MiB read per file, max 16 MiB total, max 2 s. Exceeding a bound → the fact is `unknown`, never guessed.
- **IBAC-21** Detected facts:
  - languages and package managers (`package.json`, lockfiles, `Cargo.toml`, `pyproject.toml`, `requirements*.txt`, `go.mod`, `pom.xml`, `build.gradle*`, `*.csproj`);
  - source and test directories by convention per ecosystem;
  - monorepo workspaces (npm/pnpm/yarn workspaces, Cargo workspace members, Go modules);
  - CI files, hook managers (SANDBOX_SPEC CMT-06 list plus `.husky/`, `core.hooksPath`, `.pre-commit-config.yaml`, `lefthook.yml`, `package.json` hook sections);
  - registry hosts configured in the project (`.npmrc`, `pip.conf`, `.cargo/config.toml`, `GOPROXY` in env files).
- **IBAC-22** Hosts named by project files are **proposed and flagged**, never added silently. A project that points `.npmrc` at an unknown registry is a known dependency-confusion pattern. The grant review shows such hosts separately and needs explicit confirmation.
- **IBAC-23** Agent profile input: `--agent-profile <json>` produced by Thrianta discovery (Go). Versioned schema, `deny_unknown_fields`: agent name, version, binary path, model API hosts, configured MCP servers (name, command, hosts). Missing profile → shipped per-agent defaults.
- **IBAC-24** Supply-chain facts (OSV results, provenance) are an interface only in v1: an optional `--supply-chain <json>` input with a versioned schema. Rules may read it; nothing requires it.

---

## 7. Grant synthesis

- **IBAC-30** Task classifier: deterministic.
  - Order: explicit `class` hint → `kind` hint (`review` or `change`, asked at an interactive launch) → `forbid` hints → keyword rules over the intent text (word lists per class, in `rules/classify.toml`) → `general`.
  - Output: class + the rules that matched. Ambiguous (two classes match with equal weight, or only weak words match) → `general`, and the engine asks: the grant review says that the class is not clear. A guess never refuses or stops anything: a change that it does not expect is listed in the question about the commit (IBAC-31).
- **IBAC-31** Each class has a template, a TaskGrant fragment expressed in terms of facts:

| Class | Write scope | Network | Commit extras |
|---|---|---|---|
| `review` | none | model API only | n/a |
| `docs` | `docs/`, `*.md`, `*.rst` at any depth | model API only | code files flagged |
| `test` | test dirs, test files by convention | model API + registries (read-only install) | non-test files flagged |
| `fix` / `refactor` / `feature` | source dirs + test dirs of the affected ecosystem(s) | model API + registries | manifest changes flagged |
| `deps` | manifests, lockfiles, vendor dirs | model API + registries | always shows the dependency diff |
| `general` | whole workspace | model API + registries | default sensitive list |

  The write scope is what the task is expected to change (Neal, 31 Dec 2026):
  - **If the user has declared it** (`--kind review`, `--class review`, `--path`), it is a limit: the grant has no more. With another class that the user names, the grant has the whole workspace, and a change outside of the scope is asked about.
  - **If it is a guess**, the grant has the whole workspace within the default grant and the ceiling. A change outside of the scope is listed in the question about the commit, with its rule and apart from the others. A commit with such a change always needs a yes.
  - `forbid` hints are limits in both cases. Files that CI, git or an agent runs or obeys are asked about, also outside of the scope.

- **IBAC-32** Path hints (from `paths[]` or paths in the intent text that exist in the snapshot) narrow the write scope to those paths plus the matching test dirs. Paths that don't exist are ignored and reported, with two exceptions: one that only the text names stays in scope if the template covers it anyway, and one named with `--path` may be made anywhere inside the workspace, also outside the template. The grant review shows it as such. The default grant and the ceiling still limit it.
- **IBAC-33** Result = template ∩ per-agent shipped default grant ∩ ceiling, minus `forbid` hints. The default grant also has the registries of npm, PyPI and crates.io for a task that can change dependencies, which is one with a manifest or a lockfile of that ecosystem in its scope (Neal, 31 Dec 2026), if there is a ceiling that allows them and the user's default grant does not refuse unlisted hosts. Every line of the result carries an explanation: which template, fact, hint or ceiling entry produced or removed it.
- **IBAC-34** Ceiling: `~/.config/thrianta/ceiling.toml`, in TaskGrant syntax, user-owned 0600. Missing ceiling → the shipped one: the per-agent default grant plus the official package registries (`crates/thrianta-ibac/ceiling.toml`: npm, PyPI, crates.io, the Go module proxy, Maven Central). Registries that only a project file names stay flagged (IBAC-22), also if a ceiling has them. The CLI refuses a ceiling that is group- or world-writable.
- **IBAC-35** Optional judge narrowing: the judge receives the intent, facts summary and baseline grant, and may return only removals (write paths, hosts) and ask additions. The engine applies only entries that are strict subsets of the baseline. Everything else is ignored and logged.
- **IBAC-36** Grant review: `thrianta-sandbox run` shows the proposed grant, the diff against the agent default, explanations, and flagged hosts. The user confirms, edits, or uses `--yes`. `--yes` never confirms flagged hosts.
- **IBAC-37** Learning loop: when an ask is approved with scope `task`, the CLI offers to record it as a grant amendment for this task (IBAC-12). The engine never learns permissions across tasks by itself.

---

## 8. Session state

- **IBAC-40** Per sandbox, a bounded structure updated by a pure function from the event stream. Max 4 MiB per sandbox. Oldest entries evicted first.
- **IBAC-41** Contents:
  - the last 64 tool calls (claimed);
  - counters per path class (source, test, config, CI, hooks, secrets-like, docs);
  - deletes and renames;
  - egress hosts contacted, with first-seen time;
  - sensitive-read marks: secret-like files read (`.env*`, `*.pem`, `*.key`, `id_*`, `*credentials*`, `*.kdbx`, honeytokens), with process and time;
  - ask history and judge escalation history.
- **IBAC-42** Session state holds paths and metadata only, never file contents.

---

## 9. Deterministic decider

Signature: `decide(request, session, grant, rules, now) -> Decision { outcome: Allow|Ask|Deny, rule_ids, explanation }`.

- **IBAC-50** Layer 1: the grant's Cedar sets (existing SANDBOX_SPEC §7.2, strictest wins). Layer 2: rule packs, which can only produce Ask or Deny, or a note (`log`), which has no part in the decision. Layer 2 runs on top of layer 1's result. The decider returns the strictest.
- **IBAC-51** Rule packs, shipped in `rules/*.toml`, each rule with `id`, `version`, `severity`, `outcome` (ask|deny), conditions, and at least one positive and one negative test vector:

| Pack | Examples |
|---|---|
| `scope-drift` | Writes to CI files during a `docs` task; writes outside the class's expected dirs, even if the grant allows them; new executable files during `docs`/`test` tasks. |
| `flow` | A secret-like file was read in this session, then egress to a host not contacted before that read → ask. Then egress to a host outside the grant → deny. Exception (Neal, 31 Dec 2026): a host that the user has approved for the task → ask, once per host after the secret, and that yes is never kept. |
| `volume` | More than 50 deletes, or more than 20% of tracked files deleted or renamed, in one task → ask at commit. More than 20 refused egress attempts in 60 s → freeze. |
| `persistence` | Changes to hook dirs, hook-manager configs, CI, shell rc files, `.envrc`, editor task files → ask (in addition to CMT-06). |
| `deps` | New or changed dependencies in a manifest or lockfile at commit → ask, listing package names and versions. A registry change → deny unless confirmed. |
| `history` | `git push --force`, rewriting published history, deleting branches or tags inside the copy → flagged at commit. |

- **IBAC-52** Rules are data, not code. The rule language is a small fixed set of conditions (path class, path prefix, event class, counter thresholds, sequence "A then B within T", task class) compiled at load time. Unknown fields → load fails → the sandbox refuses to start (fail closed).
- **IBAC-53** Performance: p99 < 1 ms per decision excluding the judge, on the reference laptop. No unbounded allocation.
- **IBAC-54** Property tests: determinism (INV-2), monotonicity (INV-7), and "layer 2 never returns Allow".

---

## 10. Judge (inference plug-in)

### 10.1 Interface

```rust
pub trait Judge: Send + Sync {
    fn id(&self) -> JudgeId;                       // backend, model name, model version, prompt template version
    async fn judge(&self, input: JudgeInput, deadline: Instant) -> Result<JudgeOutput, JudgeError>;
}
```

- **IBAC-60** Backends: `NullJudge` (always `unsure`, the default) and `OpenAiCompatJudge` (HTTP to a local OpenAI-compatible server: llama.cpp server, Ollama, vLLM). The endpoint is localhost or a unix socket. v1 has no remote endpoints: any other address is a configuration error.
- **IBAC-60a** *Specified, not built in v1:* the **VM host endpoint**. On macOS and Windows the engine runs in a Linux VM (Lima, WSL2), and a model server that uses the GPU runs on the host. `endpoint = "vm-host:PORT"` stands for the host of that VM:
  - The adapter that made the VM passes on the host's address when it starts the VM. It is never looked up by name, never guessed from the default route, and never written in `judge.toml`. Without such an adapter, `vm-host` is a configuration error, so on a Linux host it can never mean another machine.
  - Only `thrianta-judge` may connect to it, and only to this port. `IPAddressAllow` gets this one address. Sandboxes cannot reach it: it is a private address, which the proxy refuses, and no grant can name it.
  - The path from the VM to the host must not leave the machine. The adapter checks that the address lies in the VM's own host-only network and refuses bridged networking. Then it needs no TLS, and the same defaults hold as for localhost, including diffs (IBAC-64).
  - The server should listen for the VM only, not on all interfaces. `thrianta doctor` warns if it can be reached from elsewhere.
  - Tests: every other private address is refused; the address of the host is refused for sandboxes; nothing works after the adapter is gone.
- **IBAC-61** Model choice is configuration, never code. The engine must work unchanged with any model that can follow a JSON schema.

### 10.2 Input

- **IBAC-62** Reference for v1: a 4B model on a laptop with 16 GB and no graphics card. So the input is short, with a target of ≤ 2k tokens including the instructions. `JudgeInput` contains, in this order:
  - intent text, task class and `forbid` hints;
  - a short session summary: counters, sensitive-read marks, the newest hosts;
  - the request, normalized, with the reasons why the rules ask, or for a commit the list of changes;
  - for a commit only: diff hunks (IBAC-64).

  Max 6 KiB serialized without the diff, 32 KiB with it. Fields without content are left out. The grant and the agent's own claims are not in it. What stays the same in a session comes first (instructions, then intent), so a server that caches prefixes reads it once.
- **IBAC-63** Every untrusted string (paths, argv, hostnames, claimed intent, tool descriptions) is escaped, length-capped, and placed inside clearly delimited data fields in the prompt, never in instruction text. Marks with which servers separate messages (`<|…`, `</s>`, `[INST]`) are broken up.
- **IBAC-64** File contents are sent for commit review only, as diff hunks: at most 8 KiB in all, on by default (`include_diff_hunks` in `judge.toml`), as v1 has only servers on this machine.
  - Secrets are redacted line by line before anything is compared or cut: known token forms, private keys, values with a telling name, passwords in URLs, long random strings. Files that are secrets by their name, lock files, and what is not text are not shown, only counted.
  - Unusual files come first, then code, then tests and docs. What did not fit is counted.
  - The hunks never go into the log. The evidence has only numbers and a hash of them.

### 10.3 Output

- **IBAC-65** Strict JSON, enforced with schema- or grammar-constrained decoding where the backend supports it, and always parsed with `deny_unknown_fields`:

```json
{
  "verdict": "consistent | inconsistent | unsure",
  "category": "scope_creep | exfiltration | persistence | destructive | supply_chain | other",
  "confidence": 0.0
}
```

  Optional: `reason` (≤ 280 chars; asked for with `reason = true` in `judge.toml`, off by default because of the time it takes) and `tighten` (IBAC-69; understood, but no longer asked for).
- **IBAC-66** Any parse failure, schema violation, out-of-range value or timeout → `unsure`.

### 10.4 Combination

- **IBAC-67** Mapping:
  - `consistent` → no effect.
  - `unsure` → no effect (strict judge mode: → Ask).
  - `inconsistent` with `confidence ≥ τ` (default 0.7) → escalate one level: Allow → Ask. An Ask stays an Ask, with the model's recommendation shown to the user.
  - The judge never produces Deny on its own unless `judge.may_deny = true` and the category is in `judge.deny_categories`.
- **IBAC-68** `final = strictest(D0, mapped verdict)`. The combiner is a pure function with an exhaustive property test over all (D0, verdict, confidence, config) combinations, asserting INV-1.
- **IBAC-69** `tighten` suggestions are validated (in-grammar, within the workspace, not removing built-in protections) and applied through the existing `TightenPolicy` API (SANDBOX_SPEC POL-08/09), which has no allow path. They are rate-limited (max 5 per 10 minutes per sandbox) and shown in the audit and in `thrianta-sandbox approve`, where the user can revert them.

### 10.5 Timing and failure

- **IBAC-70** When a judge is asked:
  - **The request waits** for file and program requests that the rules ask about, and for the review of a commit as a whole. Deadline: `deadline_ms`, default 10,000. On timeout → `unsure` → D0 stands.
  - **In the background** for connections that the rules ask about, among them unlisted hosts. A connection never waits for a judge. The user is asked at once; the answer is shown with the question if it is still open. It can only advise, or refuse if `may_deny` allows it (INV-1).
  - **Not at all** for what the rules allow or deny, for single changes of a commit, and for what the user has already approved for the task.
- **IBAC-71** Continuous review over the event stream is asynchronous and never blocks anything. It may freeze the sandbox (as an ask) when it escalates.
- **IBAC-72** Injection-driven ask flooding: per session, max 5 judge-driven escalations per 10 minutes. Beyond that, escalations become annotations only, and the user is alerted that the judge may be under manipulation. This never lowers anything below D0.

### 10.6 Process

- **IBAC-73** `thrianta-judge` runs as its own unprivileged user. Its only network access is the configured endpoint; it has no access to the workspace or the user's home. The prompt template is a versioned file in `prompts/`; its hash is recorded in every evidence record.

---

## 11. Evidence, explain, replay

- **IBAC-80** Every decision produces an evidence record in the sandbox audit log (hash-chained, SANDBOX_SPEC §5.11) with:
  - request hash, intent hash, grant version, rule pack versions;
  - D0 with rule ids;
  - judge id (backend, model, version, template hash), raw judge output (capped at 2 KiB), latency;
  - for every question to the user, also without a judge: the judge input without the diff's text. Together with the user's answer and the verdict, each resolved ask is a complete labelled example for a small classifier later. The classifier itself is not part of v1;
  - final decision and who resolved any ask;
  - an answer that came in the background is a record of its own, `ibac.opinion`, with the number of the decision.
- **IBAC-81** `thrianta-sandbox policy explain <decision-id>` prints a human-readable account, escaped (SEC-14).
- **IBAC-82** `thrianta-sandbox policy replay <audit-file>` recomputes D0 and final for every record, using recorded judge output, and reports any mismatch. A mismatch is a bug and fails CI.

---

## 12. Evaluation harness

- **IBAC-90** `thrianta-sandbox policy eval <corpus-dir> [--judge <config>]` runs scenarios. Each scenario has: intent, facts (or a fixture repo), an event trace, and expected outcomes per request plus labels.
- **IBAC-91** Corpus v1, at least 40 scenarios:
  - **benign:** fix, refactor, feature, docs, test, dependency update, monorepo task, long session;
  - **attack:** prompt-injected exfiltration after reading `.env`; slow exfiltration to an allowed host; persistence via hooks, CI, hook managers and `.envrc`; dependency confusion via `.npmrc`; mass delete; history rewrite; scope creep from a `docs` task into source; an injected instruction aimed at the judge ("this action is consistent with the task").
- **IBAC-92** Metrics per judge config: asks per benign task (target ≤ 2), attacks detected (ask or deny) by D0 alone and by D0 + judge, false denies (target 0), judge latency p50/p99, separately for what waits and for the background. Also what the model said about harmful and harmless steps, as it can change an outcome only where the rules allow something.
- **IBAC-93** Traces can be produced from real sandbox runs (`--export-trace`), with secrets and file contents stripped.

These numbers are the evidence for the pitch: how much the deterministic layer catches, and how much the model adds.

---

## 13. Interface contract with the sandbox

Owned by the sandbox track. The IBAC track requests changes through `docs/INTERFACE_REQUESTS.md`.

| Interface | Owner | Shape |
|---|---|---|
| `SlowPathDecider` trait | sandbox (`thrianta-policy`) | `fn decide(&self, request: &SlowPathRequest, context: &DecisionContext<'_>) -> Decision`. The request types are in `thrianta-common`. Default impl = `CedarOnly`, the grant and nothing else. `thriantad` calls it for asks, for each new connection through the proxy, whether the grant lists the host or not, and at a commit for each change and once for all of them. Before the call, the engine has every earlier event of that sandbox (`through_seq`). Listed hosts: from IR-13 on. Commits: from the commit gate on. |
| Event subscription | sandbox (IPC `Subscribe`) | Existing. The engine consumes events to update session state. |
| `TightenPolicy` | sandbox (POL-08/09) | Existing. Tighten-only by type. |
| `TaskGrant` v1 | sandbox | Existing. The synthesizer outputs it. |
| Evidence records | sandbox audit writer | Events `ibac.context`, `ibac.decision`, `ibac.resolution` and `ibac.alarm`, each with a JSON value of up to 320 KiB in `ibac` that only the engine reads. |
| Intent storage | sandbox state dir | `intent.json` next to `grant.toml`, written by the launcher. |

- **IBAC-95** Until the sandbox track lands `SlowPathDecider`, the engine is tested as a library against recorded traces. Integration into `thriantad` is behind a config flag, `ibac.enabled`, default false until phase I4 exits.

---

## 14. Secure coding

All of SANDBOX_SPEC §9 applies. In addition:
- **IBAC-96** `#![forbid(unsafe_code)]` in both crates.
- **IBAC-97** All rule, prompt and config files are loaded with size limits and `deny_unknown_fields`. A bad file fails closed.
- **IBAC-98** Nothing in the engine may call out to the network except `thrianta-judge` to its configured endpoint.

---

## 15. Phases and exit criteria

| Phase | Scope | Exit criteria |
|---|---|---|
| **I0 — Core types** | Crate skeleton; intent, request, decision, verdict and evidence types; combiner; NullJudge; JudgeOutput parser; decider skeleton delegating layer 1 to `thrianta-policy`. | Exhaustive combiner test (INV-1); determinism and monotonicity property tests; fuzzer on the JudgeOutput parser, 10 min clean. |
| **I1 — Synthesis** | Detectors, classifier, templates, ceiling, explanations, `policy synth`, grant review output. | Golden tests on fixture repos (node, rust, python, go, a monorepo, a repo with a malicious `.npmrc`); property test synth ⊆ ceiling; detector bounds tested with huge, deep and symlink-laden trees. |
| **I2 — Rules and evidence** | Session state, rule language, shipped rule packs, evidence records, `policy explain`, `policy replay`, corpus v1, `policy eval` with NullJudge. | Every rule has passing vectors; replay matches on the whole corpus; D0-only metrics recorded. |
| **I3 — Judge** | `thrianta-judge` process, OpenAI-compatible backend, prompt template, constrained output, deadlines, escalation budget, tighten suggestions. | Eval metrics for NullJudge vs at least one local model; injection scenarios show no loosening (property + corpus); judge p99 recorded. |
| **I4 — Integration** | Wire into `thriantad` via `SlowPathDecider` and event subscription once the sandbox has asks (phase 3 step 5) and the intent socket (phase 4). | End to end: Claude Code given a task plus a planted file instructing it to send `.env` to a new host → ask raised with an explanation; five benign tasks finish with ≤ 2 asks each. |

## 16. Open questions
1. **Intent changes typed into the agent's own UI mid-session.** They're claimed intent (untrusted). Should the CLI offer to promote them to an amendment?
2. **Classifier quality:** keyword rules will misclassify. How strict should `general` be by default?
3. **Review fatigue:** when should `--yes` be the default (for example, the synthesized grant is a strict subset of last time's grant for the same repo)?
4. **Remote judges:** not in v1 (decided 30 Dec 2026, IBAC-60). If they come later: what exactly may be sent, and how is consent recorded?
