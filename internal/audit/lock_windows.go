//go:build windows

package audit

import (
	"os"

	"golang.org/x/sys/windows"
)

// The lock is far behind the content: on Windows nobody else could read it.
func tryLock(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{Offset: 1 << 30})
}
