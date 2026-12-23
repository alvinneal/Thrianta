Small programs that test a claim in the spec against real kernels. The results
are in `docs/DECISIONS.md`. They run only in the test VMs:

    THR_TTY=1 vm/box k61 sh vm/guest.sh python3 /src/vm/experiments/cgroup_entry.py
    THR_TTY=1 vm/box fedora sh vm/guest.sh python3 /src/vm/experiments/overlay_hooks.py
