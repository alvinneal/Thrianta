//go:build darwin

package platform

import (
	"context"
	"os"
	"strings"
	"syscall"
	"testing"
)

// launchd belongs to root: its sockets are refused, and the refusal must be
// recognized as such, or coverage would not mention it.
func TestListFDsDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may read every process")
	}
	pidInfo, _, err := loadLibproc()
	if err != nil {
		t.Fatal(err)
	}
	if fds, errno := listFDs(pidInfo, 1); len(fds) != 0 || errno != syscall.EPERM {
		t.Errorf("launchd: %d bytes, errno %d, want EPERM", len(fds), uintptr(errno))
	}
	snap := ProcessSnapshot{Processes: []Process{{PID: 1}, {PID: int32(os.Getpid())}}}
	listSockets(context.Background(), &snap)
	if len(snap.Gaps) != 1 || !strings.Contains(snap.Gaps[0], "network connections of 1 process") {
		t.Errorf("gaps: %q", snap.Gaps)
	}
}
