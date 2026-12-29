# What the OWASP goal needs from the sandbox

For Alvin, 2026-12-28. Based on `origin/sandbox` at `c04e7f9`, spec 0.13. Delete this file
when the work is done or in the spec.

**We are at 6 of 10 risks, and the goal is 7. Piece 1 is built (pull request #2, for your
review). Pieces 2 and 3 are worth one risk each, so one of them is enough.**
Piece 2 is in your phase 5 already. The count is our own (see [OWASP.md](OWASP.md)): it
assumes Linux and all parts together, so the sandbox has to be merged for it to be true.

| # | Work | In your spec | Completes | Today, after |
|---|---|---|---|---|
| 1 | Changes are applied only after a yes | CMT-01 to 11, phase 5 | ASI08 Cascading failures | **done: 7 of 10** |
| 2 | Signed log that has the tool calls, too | AUD-03 to 05, phase 5; ADP-01 and 02, phase 4 | ASI10 Rogue agents | 4, **5 of 7** |
| 3 | The agent never gets the real key | phase 6, but it can come earlier | ASI02 Tool misuse | 5, **6 of 8** |
| 4 | Rights for each tool | **not there**: tool calls inherit the policy (DMN-12) | nothing more: the hook covers ASI01 now, but only for connected servers | – |

2 is the best value: it needs no new design, and with it we are at 7. Point 4 is
still good to have, because the hook cannot limit what a program does by itself.

## 1. Changes are applied only after a yes

**Built** in `feat/commit-gate`: `thrianta-sandbox commit ID`. The confirmation is read from the
user's own terminal, which a sandbox never has, and not sent over the control socket.

**Done when** nothing reaches the real project without a confirmation on the control socket,
and a sensitive path (CMT-06) is asked about even if the grant allows writing it.

## 2. Signed log that has the tool calls, too

**Built, and not finished testing**: the signature in `feat/signed-log` (pull request #3), the
socket in `feat/tool-calls`, and the sending side in `thrianta hook`. It counts once the tests
in real sandboxes have passed. The socket is made in the sandbox and handed to the daemon, like
the proxy's listener, so BPF-10 needs no exception.

The signature is as you wrote it. OWASP also names the tool calls, and those are in our hook's
log, which the agent's user can write. So one small part of phase 4 would have to come along:
the intent socket with `tool_call_start` and `tool_call_end`, **without** tool-call cgroups
and the correlator. Kartik builds the sending side in `thrianta hook`.

**Done when** `audit verify` finds a changed, a missing and an added record, and a tool call of
Claude Code is in the signed log as `agent_reported`.

## 3. The agent never gets the real key

The whole plan, with a trial that worked, is in [KEYS_PLAN.md](KEYS_PLAN.md). In short: the
agent gets a placeholder and talks plain http to a name that exists only in your proxy, and the
proxy puts in the real key. That needs no TLS interception and no certificate authority, so it
does not have to wait for phase 6.

**Done when** Claude Code does a real task, a search of everything in the sandbox does not find
the key, and the attacks of step 6 of that plan are refused.

This covers API keys. With a subscription login the key stays in the sandbox, and ASI02 would
not be complete for those users.

## 4. Rights for each tool

The only one that needs a design, and that is yours. What it has to do:

- A grant can give a program or an MCP server less than the whole sandbox has: for example,
  only `git` reaches `github.com`, and the weather server reads no files of the project.
- **What is not recognized gets the smallest rights, not the largest.** The shim (ADP-03) runs
  where the agent can leave it out, so a call without it must not have more than one with it.
- A tool can never get more than the grant of the sandbox.

**Done when** two tools in one sandbox have different rights, each is refused what only the
other may do, and starting a tool without the shim gains nothing.

## Not needed for the goal

Honeytokens, gVisor, OCSF, and the correlator. They are good, but no mark depends on them.

## Please decide

1. Is the order 1, 2, 3, 4 right for you, and does it fit with finishing phase 3 first?
2. Can the small part of phase 4 (point 2) come with phase 5?
3. Can the keys come before phase 6? Who builds them: you, or Kartik with your review? Is a
   file that only root can read enough to store them, or also `systemd-creds`?
4. How would you do point 4, and is it realistic for version 1?
5. Does our count need to include subscription logins?

Decided on 2026-12-28: no more commits to the old supply-chain repository, its code is under
Thrianta's Apache 2.0 licence with both names in `LICENSE`, and the programs are called
`thrianta sbom` and `thrianta-guard`. Say so if you see it differently.

Two small things that only you can do now: run `go test ./...` of `feat/agentic-sbom` on an
Intel or AMD Linux computer, and look at our change to `internal/runner/trust_unix.go` (a group
with only the user in it may write).
