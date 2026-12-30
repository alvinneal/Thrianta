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
