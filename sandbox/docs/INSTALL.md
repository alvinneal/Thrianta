# Installation

For Linux on x86_64 with kernel 6.1 or later, systemd, and BPF LSM turned on. Meant for: Fedora,
Ubuntu 26.04 and 24.04 (HWE kernel), Debian stable, Arch, Rocky Linux and AlmaLinux 10, openSUSE
Tumbleweed.

## Install

    curl -fsSLO https://github.com/alvinneal/Thrianta/releases/download/sandbox-vVERSION/install.sh
    sh install.sh check
    sudo sh install.sh

`check` changes nothing and needs no root. It says what is missing and the command for it, also for
BPF LSM, which some distributions leave off. The installer does not change how your system starts:
you run that command yourself, and restart.

| the commands that turn BPF LSM on | |
|---|---|
| Fedora 45, Ubuntu 26.04 | the test in VMs does this: turned off, turned on with these commands, restarted. Passed on both on 31 Dec 2026 |
| Rocky Linux, AlmaLinux; Ubuntu 24.04, Debian | the same commands as on Fedora or Ubuntu, not tested there |
| Arch | from its documentation, not tested |
| openSUSE Tumbleweed | **unverified**: only from the manual pages of `sdbootutil` and `update-bootloader`. Compare with the documentation of openSUSE before you use them, and keep a way to start the system without the change |

You have to log in again afterwards, as you are now in the group `thrianta`. For somebody else:
`sudo sh install.sh --user NAME`.

## Before the first run

**Thrianta does not need git.** It reads and applies changes by itself, also those in `.git`, and never runs git.
Most agents use it, though, and see only the programs that you have. `install.sh` and `doctor` warn if it is missing.

**No git over ssh; use HTTPS remotes.** An agent has no network but HTTP and HTTPS through the proxy, and does not
see your ssh keys. `git fetch` from `git@github.com:…` or `ssh://…` fails in a sandbox. To change a remote:

    git remote set-url origin https://github.com/OWNER/REPO.git

You can also leave the remote as it is, and fetch and push yourself, outside of the sandbox.

## What is checked

`install.sh` has the public key in it. It needs `minisign`, and does not go on without it. Before it
unpacks or runs anything, it checks the signature of `SHA256SUMS`, that the signature is for this
version, and the checksum of the program.

Nothing checks `install.sh` itself for you. That takes the key from another place than the release:
`sandbox/packaging/minisign.pub` in the repository.

    curl -fsSLO https://github.com/alvinneal/Thrianta/releases/download/sandbox-vVERSION/SHA256SUMS
    curl -fsSLO https://github.com/alvinneal/Thrianta/releases/download/sandbox-vVERSION/SHA256SUMS.minisig
    minisign -V -P KEY -m SHA256SUMS
    sha256sum --check --ignore-missing SHA256SUMS

With the GitHub CLI you can also see from which commit GitHub has built it:

    gh attestation verify install.sh -R alvinneal/Thrianta

## What is installed

| | |
|---|---|
| `/usr/bin/thrianta-sandbox` | the program |
| `/etc/systemd/system` | `thriantad.service`, `thrianta-proxy.socket`, `thrianta-proxy@.service` |
| `/usr/lib/thrianta` | the version, and what removes it again |
| `/etc/apparmor.d/thrianta-sandbox` | only where AppArmor restricts user namespaces |
| `/var/lib/thrianta` | the log, and the keys of the daemon; without them it does not go on with that log |
| | the group `thrianta` and the user `thrianta-proxy` |

## Update

The same way, with the `install.sh` of the new version. Agents that run go on. If the new version does
not start, the one from before is put back. An older version is refused without `--downgrade`.

## The log

    sudo thrianta-sandbox audit verify

It is signed, and this says whether somebody has changed it. If the daemon finds a log without signatures,
from a version before there were any, it does not start, and names the command that sets the old log aside:
`sudo thrianta-sandbox audit archive`. If somebody deletes or changes the log while it runs, it begins a new one,
and every command shows a warning until you have looked at `/var/lib/thrianta/audit-changed-…` and removed it.

## Remove

    sudo sh install.sh uninstall
    sudo sh install.sh uninstall --purge

It needs no network. It refuses while sandboxes run. The log, the user and the group stay without
`--purge`. `~/.config/thrianta`, and `~/.local/state/thrianta` with changes of agents that you have not
taken over, are never touched. If you have added an option for the kernel, take it out the way you added it.
