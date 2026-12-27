# Plan: keep real keys away from the agent

Status: proposal of 2026-12-28, for Alvin and Kartik. Step 1, the trial, worked; nothing is
built in the product yet. Delete this
file when it is done, and keep what was decided in `decisions.md`.

## The problem

An agent that was tricked can read every key it can use, and send it away. Today a grant
passes the real key into the sandbox (`[env] pass`), and without the sandbox the agent can
read whatever the user can. This is the only "no" of ASI02 in `OWASP.md`.

## The idea

The agent gets a **placeholder** that is worth nothing outside its own run. The real key
stays outside the sandbox. The proxy, which is already the only way out, puts it in.

```
 in the sandbox                    outside                         internet
 agent, git, npm  -- http -->  proxy of this sandbox  -- https -->  api.anthropic.com
 has: placeholder              has: the real key                    sees: the real key
```

The agent is told to use an address such as `http://anthropic.key.thrianta` for its
model. That name exists only in the proxy. The proxy checks the placeholder, removes it,
adds the real key, and connects to the one host that belongs to this key.

**This needs no opening of encrypted traffic.** The spec has key injection in phase 6,
together with a certificate authority of our own. The tools below can be given another
address, so the plain part never leaves the sandbox's own network, and the proxy already
handles plain requests (PRX-02). So this part can come much earlier.

## What it covers

| Key | How the tool is told | First version |
|---|---|---|
| Model, Claude Code with an API key | `ANTHROPIC_BASE_URL`, `ANTHROPIC_AUTH_TOKEN` | yes |
| Model, Copilot CLI with an own provider | `COPILOT_PROVIDER_BASE_URL`, `COPILOT_PROVIDER_API_KEY` | yes |
| `git` over https | `url.<address>.insteadOf` | yes, reading; pushing only for repositories that are named |
| npm | `registry` | yes, installing only |
| `gh`, cloud tools, databases | they insist on https, or sign each request | no |
| **Subscription logins** (Claude Pro and Max, Copilot) | no setting that is documented for this | **no** |

The last row matters most: many individual developers use a subscription, not an API key.
For them the model login stays in the sandbox for now. The other keys are still protected.

## Rules

1. A key belongs to **one host, fixed when the key is added**. Neither the agent nor a
   file in the project can change that.
2. The proxy gets only the keys that the grant names, for one sandbox, in memory.
3. A placeholder is random, works only from its own sandbox, and ends with the run.
4. The proxy removes every login that the agent sends, and does not follow redirects. The
   agent gets the redirect, without the key.
5. Each key has a list of what may be done with it: methods and paths. Everything else is
   refused, and the log says so.
6. The log has the name of the key, the host, method and path. Never a value (SEC-12).
7. If anything is unclear, refuse. Never fall back to passing the real key.
8. A host that has a key is **not also in `allow_hosts`**. Otherwise a tricked agent could
   go there directly with the key of an attacker, and put the data in the attacker's account.
9. `pass` refuses names that look like keys, unless the user adds an explicit exception.

Real keys are typed into a hidden prompt (`thrianta-sandbox key add NAME --host HOST`),
never given as an argument. The daemon keeps them where only root can read, like the log.

## What the trial showed

On a Mac, on 2026-12-28, with invented keys, services and model answers. The agents had an
empty home, no Keychain, and no network except the stand-in proxy.

| Tried | Result |
|---|---|
| Claude Code 2.1.358, normal and with `--bare` | works, and runs commands |
| Copilot CLI 1.0.129, normal and offline | works, and runs commands |
| `git` clone and push over https | works; a push to a repository that is not named is refused |
| npm install of a private package | works, also with addresses of `registry.npmjs.org` in it; publishing is refused |
| Search for the real keys in 1394 files of the agents, their variables included | none |
| No, wrong or another key's placeholder, a second login | refused, 401 |
| Other paths, `..` in a path, other hosts, the real host without encryption | refused, 403 |
| Another `Host` header | ignored; the request goes to the host of the key |
| A redirect to another host | given to the agent, not followed |

Also seen: Claude Code tries to reach `api.anthropic.com` directly as well, and Copilot
`api.github.com`. Both work when that is refused, so rule 8 costs nothing here.

Not shown: Linux, Alvin's real proxy, the real services, long answers, and more than one
request on a connection. Steps 4 to 6 have to show those.

## What it does not solve

- The agent can still **use** a key while it runs: spend money, or push to a repository
  that it may push to. The limits of rule 5 make that smaller, not zero.
- Keys that are in the project itself, such as a `.env` file. The agent sees the project.
- A stolen key that already leaked. So keys should also be narrow and expire: for GitHub,
  a fine-grained token for a few repositories with an end date.

## On a Mac, and without the sandbox

There the agent runs as the user, so a proxy cannot hide a key that the user can read.
Until the sandbox runs on a Mac:

- The hook asks before keys are read, and notices when they are then sent. It has that.
- Claude Code has its own sandbox for commands, which can hide keys: `"mode": "deny"`, or
  `"mask"`, which works like this plan. Masking is experimental, and on a Mac it works for
  variables, while files are only blocked. It covers the commands, not Claude Code's own
  login. `thrianta hook --settings` could suggest a safe setup.

## Steps, Linux first

| # | Step | Whose | Done when |
|---|---|---|---|
| 1, done | **Trial**, outside the product: a small stand-in proxy, a fake key and a fake model | Kartik | Claude Code, Copilot CLI, `git` and npm work through it, and the fake key appears nowhere on the agent's side |
| 2 | Agree on this plan, and add it to the sandbox spec | both | Alvin has said yes to the rules and the storage |
| 3 | `key add`, `list`, `remove`, and keys in the grant | Alvin, or Kartik with Alvin's review | a value never shows in output, log or process list |
| 4 | The proxy puts in the model key | same | a real task runs, and a search of everything in the sandbox does not find the key |
| 5 | `git` and npm, with rule 5 | same | an install and a fetch work; a push to another repository is refused |
| 6 | Attacks as tests: wrong host, another sandbox's placeholder, redirect, login in the address, very long headers, a second request hidden in the first | both | all are refused and logged |
| 7 | Suggest the safe setup on a Mac, and show in the dashboard which keys an agent holds for real | Kartik | |
| Later | https-only tools and subscription logins, with the certificate authority of phase 6 | Alvin | first check that the terms of the provider allow it |

## Effect on the OWASP count

ASI02, 6 (logins that expire after use) goes from "no" to "partly" after step 4, and to
"yes, S" after step 6 for people who use API keys. Only then does ASI02 have 6 of 8 "yes"
and no "no", which is the proposed pass mark. For subscriptions it stays "partly", so we
have to decide which case the count is about. ASI03, 1 and 3 also improve.

## Questions for Alvin

1. Can this come before phase 6, since it needs no certificate authority?
2. Is a root-only file in the daemon's folder enough for the keys, or should they also be
   encrypted with `systemd-creds`?
3. Who does steps 3 to 5?
4. Which case counts for OWASP: API keys, subscriptions, or both?

## Sources, read on 2026-12-28

- Claude Code: [gateway](https://code.claude.com/docs/en/llm-gateway-connect),
  [login](https://code.claude.com/docs/en/authentication),
  [hiding keys from commands](https://code.claude.com/docs/en/settings-reference#sandbox-credentials)
- Copilot CLI: [own provider](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/use-byok-models)
- GitHub: [fine-grained tokens](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens)
- Sandbox: branch `sandbox` (`c04e7f9`), spec PRX-01 to 06, LCH-06, SEC-12 and phase 6
