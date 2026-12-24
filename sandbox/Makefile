# Everything runs in rootless podman containers without capabilities, and
# privileged tests run in VMs inside those. Nothing is installed on the host
# and nothing needs sudo. Only `images`, `fetch`, `deny` and `audit` use the
# network.
CARGO := cargo --offline --locked
BOX   := vm/box fedora

.PHONY: check images fetch program fmt fmt-fix clippy test deny audit vm-test system-test fuzz-smoke
check: fmt clippy test deny audit vm-test system-test fuzz-smoke

images:
	podman build -t thrianta-sbx-dev:static -f vm/Containerfile.static vm
	podman build -t thrianta-sbx-dev:fedora -f vm/Containerfile.fedora vm
	podman build -t thrianta-sbx-dev:ubuntu -f vm/Containerfile.ubuntu vm
	podman build -t thrianta-sbx-dev:k61 -f vm/Containerfile.k61 vm
	podman build -t thrianta-sbx-dev:system -f vm/Containerfile.system vm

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

# Complete systems with systemd: Fedora (SELinux), Ubuntu (AppArmor), Debian, Arch.
system-test:
	vm/system

fuzz-smoke:
	$(BOX) sh vm/fuzz 60
