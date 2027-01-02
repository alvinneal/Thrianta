# Plan: rules of your own

Status: proposal of 2027-01-02, for Alvin and Kartik. Nothing of it is built or tried out. It is a
first, small part of "Policies that users edit" (`NEXT.md` on `ibac`, section 4). Delete this file
when it is done, and keep what was decided in `decisions.md`.

## What a person gets

"Ask me before `terraform apply`." "Nothing may change in `prod/`." Written once, and it holds for
every agent, inside and outside of a sandbox, as far as each side can see it.

Today that is not possible. The rules of the hook are in its Go code, and those of the sandbox are
built into the program. A person can only set a right for each tool (`thrianta tools`).

## The idea: one format, and it exists already

The sandbox has a rule language (IBAC-51, `thrianta-ibac/rules/*.toml`). It fits:

- it can note, ask or refuse, and has **no word for allowing**
- each rule has examples where it fires and where it does not
- a file with anything unknown in it is refused

So the hook learns to read this format, instead of getting one of its own.

```toml
pack = "my-rules"
version = 1

[[rule]]
id = "prod"
version = 1
severity = "high"
outcome = "deny"
text = "nothing may change in prod"
on = ["changed", "removed"]
path = ["/workspace/prod/"]
fires = [{ request = "commit /workspace/prod/main.tf" }]
quiet = [{ request = "commit /workspace/src/main.tf" }]
```

Going by its source, the loader of the sandbox takes this file as it is. For the hook,
`/workspace/` is the folder of the project.

**One thing is missing: commands.** Proposed are two new conditions. No patterns (regex), because
they are easy to get wrong: `args` are words that all have to be there. A rule about `ran` needs
`after` today; with `program` it would not.

```toml
[[rule]]
id = "terraform"
version = 1
severity = "medium"
outcome = "ask"
text = "this changes real servers"
on = ["ran"]
program = ["terraform", "tofu"]     # new
args = ["apply"]                    # new
fires = [{ before = "exec terraform apply" }]
quiet = [{ before = "exec terraform plan" }]
```

## The same rule on both sides

| Rule about | Hook, outside of a sandbox | Sandbox |
|---|---|---|
| a file that changes | before the agent writes it | at the commit. Until then only the copy changed |
| a command | before it runs, if the hook can read it | `ran` is an event: the program runs already, and the sandbox is paused |
| a connection | only if the command names the host | each connection |
| `after`, `count`, `content`, `packages` | not at first | as today |

- **The hook is a guard rail and no wall.** A command that is hidden well gets past it.
- **Each side says what it does not enforce.** `thrianta rules` shows it next to the rule. A rule
  is never skipped in silence.

## Rules for the rules

1. **Only stricter.** The strictest answer of all rules counts, so no rule of a person can switch
   off a built-in one. If one asks too often, that is another feature.
2. **Only a person adds or removes one.** They are in `~/.config/thrianta/rules/`, next to
   `ceiling.toml`. The hook asks already before an agent writes there, and it has to ask before
   `thrianta rules add` and `remove` too.
3. **Not from projects, for now.** A project that was just downloaded should not bring texts that
   people see in a question of Thrianta. Later it could, only stricter and marked as such.
4. **Try it before it counts.** `thrianta rules add` shows which actions of the last days it would
   have stopped, like `thrianta replay`, and then asks.
5. **A file that is damaged is no open door.** The sandbox does not start, as today. The hook cannot
   stop all work, so it goes on with the last rules that were fine, and says so in each session.

## Steps

1. Agree on this page, above all on `program` and `args`.
2. Hook: read the format, for files and commands. `thrianta rules` with `add`, `remove` and a list.
3. Sandbox: load the same folder after the shipped rules.
4. App: show the rules, and add one from a question ("always ask about this").

Editing built-in rules, versions with a way back, and rules for one agent or project only stay in
`NEXT.md`. Nothing here is in the way of them.

## Questions for Alvin

1. Are `program` and `args` fine as new conditions? Do you want `args` as words, or something else?
2. Is a pause after the start enough for a command in the sandbox, or should it be asked before?
   A grant with `fs.ask` can ask for a program, but does not know its arguments.
3. The limit is 64 rules for all packs, and the shipped ones are 55. Can those of a person have a
   limit of their own?
4. May a pack of a person use `log`, or only `ask` and `deny`?
5. Is `~/.config/thrianta/rules/` right, or should it be one file, like `ceiling.toml`?
