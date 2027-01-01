#!/bin/sh
# Builds thrianta-vm into the given directory. Needs only Apple's command line tools.
set -eu
cd "$(dirname "$0")"
out=${1:?usage: build.sh DIRECTORY}
swiftc -O -warnings-as-errors -target arm64-apple-macos13 -framework Virtualization vm.swift -o "$out/thrianta-vm"
# macOS lets a program start VMs only with this entitlement. `-` is a local signature.
codesign --force --sign "${THRIANTA_SIGN:--}" --options runtime --entitlements vm.entitlements "$out/thrianta-vm"
