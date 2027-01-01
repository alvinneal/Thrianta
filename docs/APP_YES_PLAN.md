# Plan: a yes in the app that only a person can give

Status: proposal of 2027-01-01, for Alvin and Kartik. Nothing of it is built or tried out.
It answers the open question in `NEXT.md` on `sandbox`, section 2. Delete this file when it is
done, and keep what was decided in `decisions.md`.

## In short

- **The daemon asks the person itself, for every yes,** and does not trust the app or the
  command line to have done it. On Linux through polkit, the password dialog of the system.
- **A no stays one click.** It only makes things stricter.
- **On the Mac,** Touch ID or the password of the Mac, asked by the app, once it is signed.
- This also closes a gap that is there **today, without the app**.

## The problem

An agent in a sandbox cannot answer its own question: the daemon looks at the control group of
the caller (DMN-07). An agent **outside** of a sandbox runs as the user, with the same rights as
the app. So the daemon cannot tell the two apart by the user.

**Today this is enough to say yes**, for any program of the user outside of a sandbox:

    thrianta-sandbox approve        # without a terminal, prints the open questions and their ids
    thrianta-sandbox approve ID     # says yes. Needs no terminal and asks nobody

Who would do that: a second agent without a sandbox, such as one in an editor, that was tricked
or wants to "help" the first one. DMN-14 keeps the sandbox away from the answers, but the threat
model (section 2.2 of the spec) does not name this agent. This plan would add it.

## What this can and cannot do

An agent outside of a sandbox can already read and change what the user can. It needs no yes for
that. What we protect is narrower: **the walls of a sandbox do not open unless a person agreed.**

Not covered: root, a program that reads the keyboard (any program can on X11), and a person who
confirms without reading.

## Which answers need a person

| Request | Needs a person | Why |
|---|---|---|
| `ResolveAsk`, no | no | only stricter |
| `ResolveAsk`, yes, once or for the task | **yes** | opens the sandbox |
| `ResumeSandbox` | **yes, with a higher limit** | the pause was a protection |
| `TightenPolicy`, `KillSandbox` | no | only stricter |
| `commit` | no | runs as the user, who can change the project anyway |
| `discard` | no | the same, but the work of the agent is lost. Kept as it is |

## The ways we looked at

| | Way | Stops an agent outside? | |
|---|---|---|---|
| A | Only the same user, as today | no | |
| B | An answer needs a terminal | no: any program can make one | |
| C | The daemon knows the app by its file | no: an agent can start the real app with its own code loaded into it, or click in it on X11 | |
| D | The app has a secret key in a file | no: the agent can read the same file | |
| E | The app gets special rights (setgid) | GTK, which Tauri uses on Linux, refuses to start like that | |
| F | **The system asks the person** (polkit, Touch ID) | yes: needs the password or a finger | **proposed** |
| G | A hardware key that is touched | yes, the strongest | later, as an option. `thrianta-guard` can use such a key for its approvals already |

## Linux

    agent in the sandbox  ->  daemon: a question is open
    app or command line   ->  ResolveAsk, yes
    daemon                ->  polkit: "Let claude-code connect to example.com:443, this one time?"
    person                ->  password or finger
    daemon                ->  the yes counts, and the log says how it was confirmed

- **The text in the dialog comes from the daemon.** polkit accepts a text of its own from root
  (`polkit.message`). So the person sees what is really asked, even if the app was tampered with.
  This is the main reason for F: the app needs no trust at all.
- **No new library in the root process.** The daemon starts `pkcheck`, which belongs to polkit,
  with the pid, start time and user of the caller. Exit code 0 is a yes, anything else a no.
- **One new file** in the packages: `/usr/share/polkit-1/actions/`, with `auth_self` for the
  active session and `no` for all others.
- **Nothing is remembered.** `auth_self_keep` would hold for about five minutes for the caller, and
  in that time the app would have to be trusted again. "For the task" exists already for fewer questions.
- **Without polkit**, such as on a server: `sudo thrianta-sandbox approve`. The daemon accepts root
  already (DMN-08). The command line says so when `pkcheck` is missing.
- **The time goes on** while the dialog is open. If the question ends first, the answer is a no.
- **One dialog at a time** for each user, so that an agent cannot bury the person in them. The
  daemon must not hold a lock while it waits.

To watch: polkit replaces `$(name)` in the text. Names of files and hosts come from the agent, so
`$` has to be escaped as well, and long names must be cut where the person can see it.

## macOS

The engine runs in a small VM, and answers go through a pipe that only the app holds. No other
program can connect to it. What is left is the app itself:

1. **Sign the app with the hardened runtime.** Today `tauri.package.json` has it switched off, so
   nothing stops another program from loading code into the app. This needs the developer account.
2. **Touch ID or the password for a yes**, asked by the app.
3. **Later, if the app itself should not be trusted:** a key in the Secure Enclave that works only
   after Touch ID. The app signs the question and its text, and the engine checks the signature.

Until 1 is done, 2 stops clicks made by a program, but not a program that changes the app.

## The questions of the hook

They are another case. There the agent runs without a sandbox, and the hook asks before an
action. An agent that wants to get around it does not have to fake a yes. It could stop the app
and answer in its place, or switch the hook off. The hook protects these files and commands, but
it is a guard rail and no wall (`HOOK.md`). So: **keep one click there**, and no password.

The app should show the difference, as a yes for the sandbox is worth more.

## The price

A password for each yes is tiring, and people who are tired confirm without reading. Three things
keep this low: a good grant asks little, "for the task" ends repeated questions, and a finger is
quick where the system supports it. If the trial shows more than a few a day, the next step is
fewer questions, and not a weaker yes.

## Steps

1. **Trial, before anything is built:** a small program as root calls `pkcheck` with our text, on
   GNOME and KDE, on Fedora and Ubuntu. Does the whole text show? Does it work from the daemon's
   unit, with its limits? Does it work for an app started from the menu, and over ssh?
2. **Daemon:** a yes needs `pkcheck`, or root. Tests: a yes without a person is refused; the time
   runs out while the dialog is open; the app is gone; two at once; a name with `$(...)`.
3. **Command line:** the same rule for `approve`, and the way with `sudo`. This closes the gap of today.
4. **App:** answers over `ResolveAsk`, once `SubscribeUser` is there. It shows "confirm in the
   dialog of your system".
5. **macOS:** the signed app with the hardened runtime, then Touch ID.

Steps 1 to 3 do not need the app, and they are worth doing without it.

## To decide

1. **Alvin:** does an agent outside of a sandbox join the threat model as an adversary?
2. **Alvin:** may the daemon start `pkcheck`? It starts only itself today.
3. **Both:** a password for every yes, as proposed, or not for some kinds of questions?
4. **Kartik:** the developer account from Apple, which the Mac part needs.

## Sources

- [pkcheck](https://polkit.pages.freedesktop.org/polkit/pkcheck.1.html) and
  [polkit](https://polkit.pages.freedesktop.org/polkit/polkit.8.html): exit codes, `auth_self`, `auth_self_keep`
- [polkit, source](https://github.com/polkit-org/polkit/blob/main/src/polkitbackend/polkitbackendinteractiveauthority.c):
  a text of its own, only from root or the owner of the action, and `$(name)` in it
- [GTK 3, source](https://gitlab.gnome.org/GNOME/gtk/-/blob/gtk-3-24/gtk/gtkmain.c): no start with setuid or setgid
- Apple: [hardened runtime](https://developer.apple.com/documentation/security/hardened-runtime),
  [userPresence](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/userpresence)
