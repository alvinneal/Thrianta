#!/bin/sh
# One package with the app, thrianta, thrianta-textcheck and thrianta-guard in it.
set -eu
cd "$(dirname "$0")"
host=$(rustc --print host-tuple)
for p in thrianta thrianta-textcheck thrianta-guard; do
	CGO_ENABLED=0 go -C ../.. build -trimpath -o "web/src-tauri/bin/$p-$host" "./cmd/$p"
done
cd ..
# With CI, the disk image is made without opening a window of the Finder.
CI=true npm run tauri build -- --config src-tauri/tauri.package.json "$@"
