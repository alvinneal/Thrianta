# Everything runs in rootless podman containers without capabilities, and
# privileged tests run in VMs inside those. Nothing is installed on the host
# and nothing needs sudo. Only `images`, `fetch`, `deny` and `audit` use the
# network.
CARGO := cargo --offline --locked
BOX   := vm/box fedora

.PHONY: check images fetch program fmt fmt-fix clippy test deny audit vm-test system-test fuzz-smoke
check: fmt clippy test deny audit vm-test system-test fuzz-smoke

# Some of them: make images IMAGES="static fedora"
IMAGES := static fedora ubuntu k61 el10 system
images:
	. vm/limits && for i in $(IMAGES); do \
	  podman build $$limits -t thrianta-sbx-dev:$$i -f vm/Containerfile.$$i vm || exit 1; done

fetch:
	THR_NET=1 $(BOX) sh -c 'cargo fetch --locked && cargo fetch --locked --manifest-path fuzz/Cargo.toml'

# The program as it ships: one static file for every distribution (PKG-01).
program:
	vm/build
	mkdir -p dist
	$(BOX) cat /static/out/thrianta-sandbox > dist/thrianta-sandbox
	chmod 0755 dist/thrianta-sandbox

fmt:
	$(BOX) cargo fmt --all --check
fmt-fix:
	THR_RW=1 $(BOX) cargo fmt --all
clippy:
	$(BOX) $(CARGO) clippy --workspace --all-targets -- -D warnings
test:
	$(BOX) $(CARGO) test --workspace
deny:
	THR_NET=1 $(BOX) cargo deny --locked check
audit:
	THR_NET=1 $(BOX) cargo audit

# Every kernel in parallel. One: make vm-test IMAGES=k61
vm-test:
	vm/test $(IMAGES)

# Complete systems with systemd: the seven of Tier 1 (DST-01).
# In CI or on a desktop, not on a laptop.
system-test:
	vm/system

fuzz-smoke:
	$(BOX) sh vm/fuzz 60
