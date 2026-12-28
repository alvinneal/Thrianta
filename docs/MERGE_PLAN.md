# Plan: bring the supply-chain work into Thrianta

Status of 2026-12-28: steps 1 to 4 are done on the branch `feat/supply-chain`. Open are the
three questions for Alvin and Kartik below, and a run on Intel or AMD Linux. Delete this
file when that is settled.

Different from the plan: the guard itself did not compile on Windows, not only its tests,
so there it is now a program that only says so. Its files are in `~/.config/thrianta/guard/`,
apart from those of the sandbox.

- From: `Agentic-Supply-Chain-Security`, branch `feat/agentic-sbom` (`0d63c57`)
- Into: Thrianta, a new branch `feat/supply-chain` on top of `feat/event-rules` (`e4f9cbd`)

## Result

Thrianta can say what an MCP server or plugin consists of, and start it only as it was
approved. This is the code for OWASP ASI04.

| Today | After the merge | Does |
|---|---|---|
| `agentsbom` | `thrianta sbom` | reads files and reports; starts nothing |
| `agentguard` | `thrianta-guard`, its own program | approves, starts, stops, restores |

`thrianta-guard` stays separate because it starts programs written by strangers and
downloads the malware list. `thrianta` should keep reading only.

## What was tried

In throwaway copies on a Mac:

- The code builds inside Thrianta with only its import paths changed. It adds no
  dependencies, and no package or folder names collide.
- All its tests pass, except one that looks for a folder by its old path. With the
  path corrected it passes too.
- Thrianta's own tests for discovery, the CLI, the hook, the inventory and the store
  still pass, and `testdata/golden` does not change.
- The commits and their authors can be kept, if the files are moved to their new
  folders in a commit of the old repository first and merged after that. Merging first
  and moving later loses the history of each file.
- It vets for Linux and macOS. **On Windows its tests do not compile**, and Thrianta's
  CI runs there.

Not tried: the moved code on Linux, and the CI itself.

## Where the code goes

| From | To |
|---|---|
| `sbom/` | `internal/sbom/` |
| `internal/dialog/`, `internal/provenance/` | the same names |
| `cmd/agentguard/` | `cmd/thrianta-guard/` |
| `cmd/agentsbom/` | `internal/cli/sbom.go`; the old program goes away |
| `README.md` | `docs/SUPPLY_CHAIN.md` |
| `docs/ARCHITECTURE.md` | `docs/SUPPLY_CHAIN_ARCHITECTURE.md` |

## Overlaps

| What | Both have | Decision |
|---|---|---|
| finding MCP servers | Thrianta finds them, `agentsbom` reads its export | `thrianta sbom` takes them from the inventory directly |
| file access | `fsview.FS` and `sbom.FS`, with the same methods | keep both; Thrianta passes its own |
| `internal/supplychain` | stubs that nothing uses | delete |
| cleaning text for the terminal | `dialog.Clean` and the CLI's safe writer | keep both; `thrianta-guard` needs its own |
| logs | Thrianta's audit log, `launch.log` | keep both for now |
| sandboxes | Alvin's in Rust, the small one in `agentguard` | keep both; see "Later" |

## Things to take care of

1. **Folder names.** The files are in `agentsbom` folders today. They move to
   `~/.config/thrianta/guard/`, `~/.local/state/thrianta/guard/` and
   `/etc/thrianta/guard/`. Alvin's sandbox already uses the first for its grants, and
   `~/.local/state/thrianta/sandboxes/`, so the guard must stay out of those files.
   Changing the names is cheap now, as nobody uses the programs yet.
2. **The hook protects these files.** `safetyFiles` in `internal/watch/rules.go` has to
   know the new folders in the same commit, or an agent could change its own approvals
   without a question. It does not cover the sandbox's grants in `~/.config/thrianta/`
   today; the new rule closes that gap too.
3. **The promise "no network, starts nothing".** A test checks it for the whole
   `agentsbom` program. `thrianta` links both packages already, so the test has to
   check `internal/sbom` instead. That is weaker: it covers the library, not the
   program around it.
4. **Hidden values.** The inventory replaces secrets in command lines with
   `<redacted>`. `thrianta sbom` keeps working from those; it must not read the
   configuration again to get the real ones.
5. **Windows.** The guard refuses to start anything there, which is right. Its tests
   need build tags.
6. **CI.** `staticcheck` reports two lines in the moved code and one unused function in
   `internal/cli/scan.go`. The cross-compile step needs `thrianta-guard`.

## Steps

Each step is a commit that builds and passes the tests.

1. **Move**: merge with history, new import paths, Windows build tags, the corrected
   test. No change in behaviour.
2. **Rename**: `thrianta-guard`, the new folders, and the hook's rule for them.
3. **Connect**: `thrianta sbom`, `internal/supplychain` deleted.
4. **Document**: README, architecture, decisions, CI.
5. **Check**: all tests on the Mac and on Linux, race tests, all platforms, and a real
   MCP server that is approved, started, changed, refused and rolled back.

To undo it before it is merged further, delete the branch. The old repository stays as
it is, and gets a note in its README pointing here once Thrianta's branch is merged.

## Other branches

Measured after the merge: `sandbox` and `feat/live-picture` each conflict in
`docs/decisions.md` only, because all of them add entries at the end. Keep all entries.

## For Alvin and Kartik to decide

1. No more commits to the old repository once step 1 starts?
2. The old repository has no licence file. Is its code to be under Thrianta's
   Apache 2.0 licence, and whose names go into `LICENSE`? It names only Alvin today.
3. Are the names `thrianta sbom` and `thrianta-guard` right?

Only an Intel or AMD Linux computer can answer whether the guard's sandbox works there:
please run `go test ./...` on `feat/agentic-sbom` on one.

## Later, not part of this

- Start servers in Alvin's sandbox where it is available.
- Let the hook ask before an agent adds an MCP server that is not approved.
- One log instead of two.
