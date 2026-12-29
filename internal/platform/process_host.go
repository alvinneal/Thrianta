//go:build linux || darwin || windows

package platform

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"

	"github.com/shirou/gopsutil/v4/process"

	"github.com/alvinneal/Thrianta/internal/fsview"
	"github.com/alvinneal/Thrianta/internal/redact"
)

// hostLister reads the live process table through gopsutil (procfs on Linux,
// sysctl/libproc on macOS, Win32 APIs on Windows). It never executes
// anything and never reads process environments.
type hostLister struct{}

func (hostLister) List(ctx context.Context) (ProcessSnapshot, error) {
	var snap ProcessSnapshot
	procs, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return snap, fmt.Errorf("list processes: %w", err)
	}
	self := int32(os.Getpid())
	exeDenied, cmdDenied := 0, 0
	for _, p := range procs {
		if p.Pid == self {
			continue
		}
		name, err := p.NameWithContext(ctx)
		if err != nil {
			continue // process exited
		}
		pr := Process{PID: p.Pid, Name: redact.Value(name)} // a program can rename itself
		pr.PPID, _ = p.PpidWithContext(ctx)
		if exe, err := p.ExeWithContext(ctx); err == nil {
			pr.Exe = fsview.Clean(exe)
		} else if !errors.Is(err, os.ErrNotExist) {
			exeDenied++
		}
		if cmd, err := p.CmdlineSliceWithContext(ctx); err == nil {
			pr.Cmdline, _ = redact.Args(cmd)
		} else {
			cmdDenied++
		}
		pr.Username, _ = p.UsernameWithContext(ctx)
		snap.Processes = append(snap.Processes, pr)
	}
	if exeDenied > 0 {
		snap.Gaps = append(snap.Gaps, fmt.Sprintf("%d processes belong to other users or the system, and their program paths cannot be read without administrator rights", exeDenied))
	}
	if cmdDenied > 0 {
		snap.Gaps = append(snap.Gaps, fmt.Sprintf("%d processes' command lines cannot be read without administrator rights", cmdDenied))
	}
	listSockets(ctx, &snap)
	sort.Slice(snap.Processes, func(i, j int) bool { return snap.Processes[i].PID < snap.Processes[j].PID })
	return snap, nil
}
