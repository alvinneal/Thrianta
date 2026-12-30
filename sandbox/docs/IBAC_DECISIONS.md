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
