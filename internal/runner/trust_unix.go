//go:build unix

package runner

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

// checkTrusted refuses to execute a binary that someone other than root or
// the current user could have planted or modified: the file (after
// resolving symlinks) and its directory must be owned by root or the
// current user and must not be group- or world-writable.
func checkTrusted(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDenied, err)
	}
	uid := uint32(os.Getuid())
	for _, p := range []string{resolved, filepath.Dir(resolved)} {
		st, err := os.Stat(p)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrDenied, err)
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("%w: cannot read owner of %s", ErrDenied, p)
		}
		if sys.Uid != 0 && sys.Uid != uid {
			return fmt.Errorf("%w: %s is owned by uid %d (not root or the current user)", ErrDenied, p, sys.Uid)
		}
		if st.Mode().Perm()&0o022 != 0 && st.Mode()&os.ModeSticky == 0 {
			return fmt.Errorf("%w: %s is writable by other users", ErrDenied, p)
		}
		if p == resolved && !st.Mode().IsRegular() {
			return fmt.Errorf("%w: %s is not a regular file", ErrDenied, p)
		}
	}
	// a sticky world-writable directory (/tmp) still lets its owner swap
	// files; only accept it when the binary itself is ours or root's,
	// which the loop above already required.
	return nil
}

// isolate puts the probe in its own process group and kills the whole
// group on timeout, so children the binary spawns cannot outlive the probe.
func isolate(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
