# Making a release

GitHub builds, you sign, you publish. The key is never on GitHub, so somebody who takes over the account
or the workflow cannot make a release that `install.sh` accepts.

## Once

    minisign -G -E -p sandbox/packaging/minisign.pub

Without `-E` if your minisign is older than 2.0 and does not know it. The key has to be an Ed25519 one:
Debian, Ubuntu and openSUSE have minisign 0.11 and 0.12, which cannot check the new kind. Choose a
password, keep a copy of `~/.minisign/minisign.key` offline, and commit only `minisign.pub`. There is no
way to replace a lost key for those who have an old `install.sh`; they need the new one.

Best also protect the tags `sandbox-v*` in the settings of the repository, so only you can make them.

## Each time

1. Set `version` in `sandbox/Cargo.toml`, run `cargo check` for `Cargo.lock`, commit, push, and wait until the
   workflow `sandbox` has passed for this commit.
2. `git tag -a sandbox-vX.Y.Z -m "Thrianta sandbox X.Y.Z"` and push the tag. The workflow `sandbox-release` makes a draft
   with the program, `install.sh`, `SHA256SUMS` and attestations. It fails if the tag and `Cargo.toml` differ, or without the public key.
3. `sandbox/packaging/sign-release X.Y.Z`. It checks that the tag is the same commit here and on GitHub, that CI has tested it,
   that GitHub has made the files from it, and that `install.sh` is the one of that commit. Then it asks for the password of the key, and uploads the signature.
4. Write the notes, and publish the draft with the command that it prints.

Without the signature, `install.sh` installs nothing. If something is wrong, delete the draft and make a new version: a tag is not used twice.

## What tests it

| | where |
|---|---|
| `install.sh` with made-up systems and wrong downloads, and the commands for minisign | `tests/install/test.sh`, all of Tier 1, containers in CI |
| `packaging/release`, `packaging/sign-release` | `tests/install/sign.sh`, container in CI |
| the program as it ships, installed, updated and removed by `install.sh` | `tests/install/real.sh`, on the machine of CI, if that can run it |
| the units and `packaging/install.sh` on complete systems | `make system-test`, in CI |
| the commands that turn BPF LSM on | not tested |
