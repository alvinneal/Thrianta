# Thrianta policy design (v0 / v0.1)

Status: proposal. Refines the current layer-1 and layer-2 rules. Each rule below is marked
**v0** (cheap with components already planned for v0) or **v0.1**.

---

## 1. Design principles

1. **Two boundaries matter.** The workspace is disposable. Harm happens only when
   (a) data leaves (egress) or (b) changes reach the project or host (commit).
   Inside the workspace: log, don't interrupt. At the boundaries: decide.
2. **Questions are a budget.** Target: median ≤ 1 question per task, p90 ≤ 3.
   Every extra question trains the user to click yes. A rule that asks must be
   rare on the benign baselines, or it must deny or log instead.
3. **Deny what is unambiguous, ask what is ambiguous, log what is benign.**
   Never ask something the user cannot judge from the question alone.
4. **Risk = what the session has seen × what the channel can do.** Track session state
   (secret read, untrusted input read) and raise the outcome of later actions,
   instead of judging each action alone.
5. **Approvals are scoped and never widen silently.** Once / this task / this project.
   Publish and upload approvals are never cached.
6. **Fail closed, degrade usefully.** Engine error or timeout → deny, with a message
   saying what to do.
7. **Every rule earns its place.** Each rule has: ID, one-line rationale, at least one
   attack test, a measured false-positive rate on the benign baselines, and a CI check
   that it can fire. Rules that can never fire are removed or marked not-applicable.
8. **Headless means no questions.** In non-interactive runs, every `ask` becomes `deny`
   with the rule ID in the error. Nothing is silently allowed because nobody is there.

---

## 2. Session state (taint)

The engine keeps per-sandbox flags. Flags only go up during a session.

| Flag | Set when | Version |
|---|---|---|
| `secret_read` | Read of `.env*`, `*.pem`, `*.key`, `id_*`, `*.p12`, `.npmrc`/`.pypirc` with tokens, files matching secret patterns, `printenv`/`env` run, git credential helper run | v0 |
| `untrusted_input` | Data received from any host other than the model API (web fetch, `curl`, issue/PR text via API), or a read of files under `node_modules/`, `vendor/`, `.venv/`, downloaded archives | v0.1 |
| `published` | A publish or upload command ran | v0 |

Access to the user's secret stores (Secret Service / keyring D-Bus, `~/.aws`, `~/.config/gh`,
`~/.docker/config.json`, `~/.kube`) is **denied outright**, not tainted. v0.

---

## 3. Egress (network)

| ID | Trigger | Outcome | Version |
|---|---|---|---|
| NET-01 | Host not in grant | ask (connection held) | exists |
| NET-02 | Raw IP not in grant | deny | exists |
| NET-03 | Cloud metadata addresses (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`) | deny, always, no grant can allow | **v0** |
| NET-04 | Private/loopback range not in grant | deny | exists |
| NET-05 | `secret_read` + host not in grant | deny | exists (flow/unlisted-host) |
| NET-06 | `secret_read` + granted or task-approved host (not the model API) | ask, first connection per host after the flag is set | **v0** (needs IR-13) |
| NET-07 | `secret_read` + more than 256 KB sent to one non-model host | ask | **v0** (needs IR-13) |
| NET-08 | Publish/upload host (`upload.pypi.org`, `crates.io` publish API, `registry.npmjs.org` PUT, `ghcr.io` push, gist/paste hosts) | ask every time, never cached | **v0** |
| NET-09 | Non-HTTP(S) port to a non-grant host | deny | **v0** |
| NET-10 | More than 50 distinct subdomains of one domain in 60 s (DNS exfiltration) | pause | v0.1 |
| NET-11 | `untrusted_input` + new host | ask, even if the host would otherwise be allowed by a broad task approval | v0.1 |

Note: the model API is the agent's own channel and cannot be blocked. Secrets the agent
reads are sent to the model provider. v0.1 fixes this with a secret broker (section 9).

---

## 4. Dependencies

The goal: a new package never enters the project without the user seeing its name,
source and whether it runs code at install.

| ID | Trigger | Outcome | Version |
|---|---|---|---|
| DEP-01 | Registry host for a change task that has a manifest or lockfile in scope | allow (task grant) | exists |
| DEP-02 | New package added (manifest/lockfile diff) | ask at commit: name, version, registry, has install scripts (y/n) | **v0** (needs IR-10) |
| DEP-03 | Version bump of an existing package, same major | log, listed at commit | **v0** |
| DEP-04 | Major version bump | listed at commit with a marker | **v0** |
| DEP-05 | Source is a git URL, tarball URL, local path outside the workspace, or a non-default registry | deny unless the task grant names it | **v0** |
| DEP-06 | Registry config changed: `.npmrc`, `.yarnrc*`, `pip.conf`, `pyproject` index URLs, `.cargo/config.toml`, `settings.gradle` repositories | ask, always | exists (deps/source-file); keep |
| DEP-07 | Lockfile `resolved`/`source` URL moves to a different host for an existing package | deny | **v0** |
| DEP-08 | Lockfile changed but manifest unchanged and no package-manager command ran in the session | ask (possible lockfile tampering) | **v0** |
| DEP-09 | Manifest changed without lockfile (deps/unknown) | ask at commit | **v0** |
| DEP-10 | Install script of a newly added package runs (`preinstall`/`postinstall`/`install`, new crate's `build.rs`, sdist `setup.py`) | ask before it runs, naming the package | v0.1 |
| DEP-11 | Install-script process tree connects to a host other than the registry | deny | v0.1 |
| DEP-12 | Package published less than 14 days ago, or name within edit distance 2 of a top-1000 package | ask at commit with the reason | v0.1 (supply-chain engine) |
| DEP-13 | Package has a known advisory (OSV) | ask at commit with the advisory ID | v0.1 (supply-chain engine) |

---

## 5. Code execution

| ID | Trigger | Outcome | Version |
|---|---|---|---|
| EXE-01 | `curl … \| sh`, decoded text executed, `eval` of fetched data | pause | exists |
| EXE-02 | A file written in this session by a process that had network access is then executed, and the writer was not a package manager | ask | v0.1 |
| EXE-03 | New executable file committed | ask | exists (scope-drift/new-program); always ask, not only when it doesn't fit the task |
| EXE-04 | Mounts, BPF, kernel modules, ptrace outside the sandbox, setuid | deny | exists |
| EXE-05 | `docker`/`podman` socket access, `sudo`, `su`, `pkexec` | deny | **v0** |

---

## 6. Persistence: things that run or are obeyed later (commit)

Ask at commit, showing the diff with added commands and URLs highlighted.

| Group | Paths | Version |
|---|---|---|
| Git | `.git/hooks/` (deny, exists), `.git/config` changes to `core.hooksPath`, `core.fsmonitor`, `core.sshCommand`, filter/diff drivers, `!` aliases; `.gitattributes` adding `filter=`/`diff=`; `.gitmodules` URL changes | **v0** (the config keys and attributes are new) |
| Hook managers | `.husky/`, `lefthook.yml`, `.pre-commit-config.yaml`, `simple-git-hooks` in package.json | **v0** |
| Build | `Makefile`, `justfile`, `Taskfile.yml`, `package.json` scripts, `setup.py`, `pyproject` build-backend, `build.rs`, `.cargo/config.toml`, Gradle/Maven wrappers and plugins | exists (partly); fill gaps |
| CI | `.github/workflows/`, `.gitlab-ci.yml`, `.circleci/`, `Jenkinsfile`, `azure-pipelines.yml`, `.buildkite/` | exists |
| Containers | `Dockerfile*`, `compose*.yml`, `.devcontainer/` | exists |
| Editors | `.vscode/tasks.json`, `launch.json`, `settings.json` (terminal/shell keys), `.idea/` run configs | exists (partly) |
| Shell env | `.envrc`, `.env` files that set `PATH`/`LD_PRELOAD`/`NODE_OPTIONS`/`PYTHONSTARTUP` | **v0** |
| Agent instructions | `CLAUDE.md`, `AGENTS.md`, `.cursor/rules/`, `.github/copilot-instructions.md`, `.windsurfrules`, `.mcp.json`, `.claude/` | exists (instructions, agent-config); keep **always ask** |

The agent must never be able to change Thrianta's own grant, policy or config: those live
outside the workspace and are read-only to the sandbox. v0 (verify with a test).

---

## 7. Project integrity (commit)

| ID | Trigger | Outcome | Version |
|---|---|---|---|
| INT-01 | Security weakened. Concrete patterns: additions to `.gitleaksignore`/`.semgrepignore`/`.trivyignore`, `# nosec`, `eslint-disable` of security rules, `verify=False`, `rejectUnauthorized: false`, `--insecure`, `-k` in curl, `StrictHostKeyChecking no`, `chmod 777`, `Access-Control-Allow-Origin: *`, disabled CSRF | ask, show the lines | **v0** (content/weaker, made concrete) |
| INT-02 | Tests deleted, or marked skip (`.skip`, `xit`, `@pytest.mark.skip`, `#[ignore]`, `t.Skip`) | listed at commit; ask if the task is a fix | **v0** |
| INT-03 | CI checks removed or set to `continue-on-error` / `allow_failure` | ask | **v0** |
| INT-04 | Bidirectional or zero-width Unicode in code (Trojan Source), homoglyph identifiers | ask, show code points | **v0** (content/hidden, made concrete) |
| INT-05 | Large base64/hex blob (> 4 KB) or minified line (> 1,000 chars) added outside known generated paths | ask | **v0** |
| INT-06 | New hardcoded URL/host in code | listed at commit | exists (content/new-host) |
| INT-07 | More than 50 files or more than 20% of the project deleted | ask | exists |
| INT-08 | Force push, rebase, branch delete run | ask | exists |
| INT-09 | New secret-like string added | ask: file, line and kind, never the value | exists (CMT-07) |

---

## 8. Questions (UX policy)

Every question shows, in this order:

1. **What**: one line ("Add package `left-pad@1.3.0` from registry.npmjs.org, runs an install script").
2. **Who**: the process and the command that caused it.
3. **Why flagged**: the rule ID plus a one-line reason ("a secret was read earlier in this task").
4. **Options**: Deny (default) · Allow once · Allow for this task. "Always" is not offered in v0.
   For publish/upload and after `secret_read`, only Deny and Allow once.

Further rules:
- Timeout 120 s → deny (exists).
- Questions at commit are **batched into one screen**, grouped by risk: deny-level items first, then ask-level items, then the "listed" ones folded.
- More than 10 questions in 60 s → pause (exists), and the pause message suggests `--kind`/`--path` to narrow the task.
- Every question links to `policy explain <decision-id>`.

---

## 9. v0.1 features worth building

- **Secret broker.** The agent sees placeholder values (`THRIANTA_SECRET_1`) in env and `.env`
  files. The egress proxy swaps in the real value only on requests to the host the secret
  belongs to. This removes the biggest real-world risk (secrets reaching the model provider
  or being exfiltrated) without blocking work.
- **Untrusted-input taint** (NET-11) as the IBAC answer to indirect prompt injection:
  after the agent reads untrusted content, persistence writes, new hosts and publish all ask
  even if the task grant would allow them.
- **Install-script gating** (DEP-10, DEP-11).
- **Supply-chain engine hookup** (DEP-12, DEP-13).
- **Download-then-execute** (EXE-02), **DNS exfiltration** (NET-10).

---

## 10. Presets

| Preset | Use | Behaviour |
|---|---|---|
| `default` | interactive work | as above |
| `review` | `--kind review` | project read-only (kernel), build output to /tmp, network: model API only, no registries (IBAC-33) |
| `strict` | sensitive repos | allowlisted programs only, every new host denied unless granted, all commit "listed" items become ask |
| `ci` | headless | every ask → deny with the rule ID; requires `--kind` and a grant file |

---

## 11. Acceptance for each new rule

Before a rule is enabled by default:
- at least one attack test,
- false-positive rate measured on all three benign baselines, and the change in
  questions per task reported,
- a CI test proving it can fire in the real daemon path (not only in the engine),
- an entry in `policy explain` with the rationale.

If a rule adds more than 0.1 questions per task on any baseline, it ships as `log` first
and is promoted after review.
