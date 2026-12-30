Small programs that test a claim in the spec against real kernels. The results
are in `docs/DECISIONS.md`. They run only in the test VMs:

    THR_TTY=1 vm/box k61 sh vm/guest.sh python3 /src/vm/experiments/cgroup_entry.py
    THR_TTY=1 vm/box fedora sh vm/guest.sh python3 /src/vm/experiments/overlay_hooks.py
    THR_TTY=1 vm/box fedora sh vm/guest.sh python3 /src/vm/experiments/file_open_overlay.py
    THR_TTY=1 vm/box fedora sh vm/guest.sh python3 /src/vm/experiments/verify.py
    THR_TTY=1 vm/box ubuntu sh vm/guest.sh python3 /src/vm/experiments/namespaces.py
    THR_TTY=1 vm/box fedora sh vm/guest.sh python3 /src/vm/experiments/file_identity.py
    THR_TTY=1 vm/box fedora sh vm/guest.sh python3 /src/vm/experiments/stacked_overlay.py
    THR_TTY=1 vm/box ubuntu sh vm/guest.sh python3 /src/vm/experiments/fork_bomb.py

`overhead.py` is started by `vm/overhead`.
