# Making a release

GitHub builds, you sign, you publish. The key is never on GitHub, so somebody who takes over the account
or the workflow cannot make a release that `install.sh` accepts.

## v0 checklist, before the first tag

- [ ] The complete systems pass in CI (workflow `sandbox`).
- [ ] `install.sh` passes in the VMs, Fedora and Ubuntu (workflow `sandbox-release`).
- [x] Each sandbox is a systemd scope with `Delegate=yes` in `thrianta.slice` (`vm/scopes` passes; Q10), and the warning in the README is gone.
- [ ] `INSTALL.md` says what was tested.
- [ ] `packaging/THIRD-PARTY` is up to date: `make third-party`, also in CI. After a change of the dependencies, `make third-party-fix`.

Then, just before the tag. Until then, all tests use keys that they make and throw away:

- [ ] Create the real key, with a password, and back it up: [The key](#the-key).
- [ ] Verify its signature with the minisign of Ubuntu LTS and Debian, in containers: [The key](#the-key).
- [ ] Commit `packaging/minisign.pub` and `packaging/minisign.pub.minisig`, and wait for CI.

## Merging into `main`

Every merge into `main` is one new commit with exactly the files of `ibac`, so the first line has to print something: it
shows that `main` has nothing that `ibac` lacks.

    git log --format=%T ibac | grep -x "$(git rev-parse 'origin/main^{tree}')"
    git branch -f main "$(git commit-tree 'ibac^{tree}' -p origin/main -F MESSAGE)"

- No attribution to Claude, neither in this commit nor in any other new one, on any branch.
- `Co-authored-by` only for people whose work is in it, with the noreply address of their GitHub account. No other trailers.
- Before the push, scan it for secrets: `.github/secret-scan push origin`, as the hook `pre-push` does.
- The history step by step stays on `ibac` and `sandbox`. Old commits there are not rewritten.

## The key

Once, before the first release.

    minisign -G -E -p sandbox/packaging/minisign.pub
    minisign -S -s ~/.minisign/minisign.key -m sandbox/packaging/minisign.pub -t "the key of the Thrianta releases"

The first command asks for a password; `sign-release` refuses a key without one. The second one makes
`minisign.pub.minisig`, with which CI proves that the minisign of each Tier 1 system can check this key.

With minisign older than 2.0, leave `-E` out. The key has to be an Ed25519 one: Debian, Ubuntu and
openSUSE have minisign 0.11 and 0.12, which cannot check the new kind. The secret key is in
`~/.minisign`, outside of the repository. Commit only `minisign.pub` and `minisign.pub.minisig`.

A copy on a drive that is not always connected, and the proof that it and the password work:

    cp ~/.minisign/minisign.key /run/media/$USER/DRIVE/thrianta-minisign.key
    minisign -R -s /run/media/$USER/DRIVE/thrianta-minisign.key -p /tmp/check.pub
    diff <(sed -n 2p /tmp/check.pub) <(sed -n 2p sandbox/packaging/minisign.pub) && echo "backup is good"

Keep the password somewhere else than the drive.

The proof that the minisign of Ubuntu LTS and Debian can check it, before it is committed. Each has to end
with `the key of the Thrianta releases`:

    cd sandbox/packaging
    for i in ubuntu:24.04 ubuntu:26.04 debian:stable; do
      podman run --rm -v "$PWD:/k:ro,z" docker.io/library/$i sh -c 'apt-get update -qq && apt-get install -yqq minisign >/dev/null 2>&1
        minisign -v; minisign -V -Q -P "$(sed -n 2p /k/minisign.pub)" -m /k/minisign.pub'
    done

CI repeats this on all of Tier 1 as soon as the two files are there. There is no way to replace a lost key for those who have an old `install.sh`; they need the new one.

Best also protect the tags `sandbox-v*` in the settings of the repository, so only you can make them.

## Each time

1. Set `version` in `sandbox/Cargo.toml`, run `cargo check` for `Cargo.lock`, commit, push, and wait until the
   workflows `sandbox` and `sandbox-release` have passed for this commit.
2. `git tag -a sandbox-vX.Y.Z -m "Thrianta sandbox X.Y.Z" origin/main` and push the tag. The workflow `sandbox-release` makes a draft
   with the program, `install.sh`, `SHA256SUMS` and attestations. It fails if the tag and `Cargo.toml` differ, if the commit is not on `main`, or without the public key.
3. `sandbox/packaging/sign-release X.Y.Z`. It checks that the tag is the same commit here and on GitHub, that CI has tested it,
   that GitHub has made the files from it, and that `install.sh` is the one of that commit. Then it asks for the password of the key, and uploads the signature.
4. Write the notes, and publish the draft with the command that it prints.

Without the signature, `install.sh` installs nothing. If something is wrong, delete the draft and make a new version: a tag is not used twice.

## What tests it

| | where |
|---|---|
| `install.sh` with made-up systems and wrong downloads, and the commands for minisign | `tests/install/test.sh`, all of Tier 1, containers in CI |
| `packaging/release`, `packaging/sign-release` | `tests/install/sign.sh`, container in CI |
| `install.sh` with the program as it ships: BPF LSM off and turned on, a task, update, removal | `tests/install/vm`, Fedora 45 and Ubuntu 26.04 in VMs, in CI |
| the units and `packaging/install.sh` on complete systems | `make system-test`, in CI |
| the commands that turn BPF LSM on, on the other systems | not tested |
