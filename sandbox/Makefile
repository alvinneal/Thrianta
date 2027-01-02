# Everything runs in rootless podman containers without capabilities, and
# privileged tests run in VMs inside those. Nothing is installed on the host
# and nothing needs sudo. Only `images`, `fetch`, `deny` and `audit` use the
# network.
CARGO := cargo --offline --locked
BOX   := vm/box fedora

.PHONY: check images fetch program fmt fmt-fix clippy test speed third-party third-party-fix deny audit vm-test system-test fuzz-smoke
check: fmt clippy test third-party deny audit vm-test system-test fuzz-smoke

# Some of them: make images IMAGES="static fedora"
images:
	. vm/limits && for i in $(or $(IMAGES),static fedora ubuntu k61 el10 system); do \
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
	$(BOX) $(CARGO) check --manifest-path fuzz/Cargo.toml --target-dir /target/fuzz-check
test:
	$(BOX) $(CARGO) test --workspace
# How long the engine takes for a decision, optimized as in the program (IBAC-53).
P99_MS ?= 1
speed:
	$(BOX) env THRIANTA_P99_MS=$(P99_MS) $(CARGO) test --release -p thrianta-ibac --test rules -- --exact ibac53_a_decision_is_fast --nocapture
# Whose code is in the program, and the texts of their licences: packaging/THIRD-PARTY.
third-party:
	$(BOX) python3 -I packaging/third-party --check
third-party-fix:
	THR_RW=1 $(BOX) python3 -I packaging/third-party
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
