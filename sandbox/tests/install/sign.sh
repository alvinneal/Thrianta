#!/bin/sh
# Tests of packaging/release and packaging/sign-release, with a made-up GitHub. Only for a
# container that is thrown away; needs git, minisign, file and readelf, and a static program.
#   tests/install/sign.sh PROGRAM
set -eu
[ -e /run/.containerenv ] || [ -e /.dockerenv ] || { echo "only in a container" >&2; exit 1; }
program=$1 src=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); cd "$T"; export FAKE="$T" HOME="$T"
mkdir -p repo/sandbox bin draft
cp "$src/../LICENSE" repo/
cp -R "$src/install.sh" "$src/packaging" repo/sandbox/
for k in key other; do printf 'word\nword\n' | minisign -G -E -p $k.pub -s $k >/dev/null 2>&1 || printf 'word\nword\n' | minisign -G -p $k.pub -s $k >/dev/null; done
{ minisign -G -E -W -p open.pub -s open || minisign -G -W -p open.pub -s open; } >/dev/null 2>&1
git config --global user.name test; git config --global user.email test@test.invalid; git config --global init.defaultBranch main
cp key.pub repo/sandbox/packaging/minisign.pub
cd repo; git init -q; git add .; git commit -qm one; git tag sandbox-v1.2.3; git rev-parse HEAD >../commit; cd ..
cat >bin/gh <<'S'
#!/bin/sh
echo "$*" >>"$FAKE/gh.log"
case "$1 $2" in
  "api "*) cat "$FAKE/commit" ;;
  "release view") cat "$FAKE/isdraft" ;;
  "run list") case $* in *"--workflow ${UNTESTED:-none}.yml"*) echo 0 ;; *) echo 1 ;; esac ;;
  "release download") while [ "$1" != -D ]; do shift; done; cp "$FAKE"/draft/* "$2" ;;
  "attestation verify") ! grep -q "${3##*/}" "$FAKE/forged" ;;
  "release upload") cp "$6" "$FAKE/uploaded" ;;
  *) echo "gh: $*" >&2; exit 1 ;;
esac
S
chmod 755 bin/gh; export PATH="$T/bin:$PATH" MINISIGN_KEY="$T/key"
good() { # a draft as the workflow makes it
  rm -rf "${T:?}/draft" "${T:?}/uploaded"
  repo/sandbox/packaging/release 1.2.3 "$program" key.pub draft
  git -C repo rev-parse sandbox-v1.2.3 >commit; echo true >isdraft; echo nothing >forged
}
failed=0
sign() { # NAME yes|no TEXT [ARGUMENT]
  what=$1 want=$2 text=$3; shift 3
  if echo word | repo/sandbox/packaging/sign-release 1.2.3 "$@" >out 2>&1; then got=yes; else got=no; fi
  if [ -e uploaded ]; then up=yes; else up=no; fi
  if [ "$got $up" = "$want $want" ] && grep -qF -- "$text" out; then echo "ok    $what"
  else echo "FAIL  $what: $got, uploaded: $up"; cat out; failed=1; fi
}
good; cp -R draft again; good; diff -r draft again; echo "ok    the same input gives the same files"
d=thrianta-sandbox-1.2.3; tar -xzf draft/$d-linux-x86_64.tar.gz
cmp $d/LICENSE repo/LICENSE; cmp $d/packaging/THIRD-PARTY repo/sandbox/packaging/THIRD-PARTY; echo "ok    the licences are in it"
sign "a good draft" yes "--draft=false"
[ "$(minisign -V -Q -P "$(sed -n 2p key.pub)" -x uploaded -m draft/SHA256SUMS)" = "thrianta-sandbox 1.2.3" ]
for w in sandbox sandbox-release; do
  good; UNTESTED=$w sign "$w has not passed" no "the workflow '$w' has not passed"
  good; UNTESTED=$w sign "and that is wanted" yes "WARN  the workflow $w" --without-ci
done
good; MINISIGN_KEY="$T/open" sign "a key without a password" no "no Ed25519 key with a password"
good; echo false >isdraft; sign "published already" no "there is no draft"
good; echo 0123 >commit; sign "the tag is another commit on GitHub" no "is another commit"
good; echo install.sh >forged; sign "no attestation" no "does not confirm that it made install.sh"
good; echo x >>draft/thrianta-sandbox-1.2.3-linux-x86_64.tar.gz; sign "a wrong checksum" no "a checksum is wrong"
good; echo x >>draft/install.sh; (cd draft && sha256sum thrianta-*.gz install.sh >SHA256SUMS); sign "another install.sh" no "install.sh is not the one"
good; echo "$(printf '0%.0s' $(seq 64))  more" >>draft/SHA256SUMS; sign "another file in the list" no "names other files"
good; MINISIGN_KEY="$T/other" sign "the wrong key" no "this is not the key"
good; cp other.pub repo/sandbox/packaging/minisign.pub; sign "another public key here" no "another public key"; cp key.pub repo/sandbox/packaging/minisign.pub

refused() { # TEXT ARGUMENT...
  text=$1; shift
  if repo/sandbox/packaging/release "$@" new >out 2>&1 || [ -e new ] || ! grep -qF -- "$text" out; then echo "FAIL  release $*"; cat out; failed=1
  else echo "ok    refused: $text"; fi
}
printf 'x\nRWshort\n' >short.pub
refused "is not static" 1.2.3 /bin/ls key.pub
refused "is no version" 1.2 "$program" key.pub
refused "is no version" '1.2.3|x' "$program" key.pub
refused "is missing" 1.2.3 "$program" none.pub
refused "is no Ed25519 key" 1.2.3 "$program" short.pub
exit $failed
