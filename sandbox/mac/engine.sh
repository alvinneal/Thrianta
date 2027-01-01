#!/bin/sh
# Builds the engine for the VM on a Mac, in Docker: static files for Linux on ARM, in the
# given directory. The image is that of ../vm/Containerfile.static, of the same Alpine
# release for ARM. Only making the image and the first `cargo fetch` use the network.
set -eu
cd "$(dirname "$0")/.."
out=$(cd "${1:?usage: engine.sh DIRECTORY}" && pwd)
base=alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
image=thrianta-sbx-dev:static-arm64
docker image inspect "$image" >/dev/null 2>&1 ||
  sed "s|^FROM .*|FROM $base|" vm/Containerfile.static | docker build --platform linux/arm64 -t "$image" -f - vm
box() { docker run --rm -v "$PWD:/src:ro" -v thrianta-cargo:/cargo -v thrianta-arm-static:/target -v "$out:/out" "$@"; }
box "$image" cargo fetch --locked --target aarch64-unknown-linux-musl
box --network=none "$image" sh -euc '
  build() { cargo build --offline --locked --quiet --target aarch64-alpine-linux-musl "$@"; }
  build --release -p thrianta-cli --features static & program=$!
  build -p thrianta-vm-tests --features thrianta-bpf/static & tests=$!
  wait $program; wait $tests
  cd /target/aarch64-alpine-linux-musl
  cp release/thrianta-sandbox debug/thrianta-vm-tests /out/
  ! readelf -ld /out/thrianta-sandbox | grep -E "INTERP|NEEDED"'
