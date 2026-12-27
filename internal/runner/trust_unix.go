//go:build unix

package runner

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// checkTrusted refuses to execute a binary that someone other than root or
// the current user could have planted or modified: the file (after
// resolving symlinks) and its directory must be owned by root or the
// current user and must not be writable by anyone else. Writable by a group
// is fine if the current user is alone in it: many Linux systems give each
// user such a group, and make new files writable by it (umask 002).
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
		perm := st.Mode().Perm()
		others := perm&0o002 != 0 || perm&0o020 != 0 && !ownGroup("/etc/passwd", "/etc/group", uid, sys.Gid)
		if others && !(st.IsDir() && st.Mode()&os.ModeSticky != 0) {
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

// ownGroup reports whether the user uid is the only one in the group gid: it
// is the user's main group and has the user's name, nobody else is listed in
// it, and it is nobody else's main group. Whatever is unclear means no.
// ponytail: reads the local files only, so members that a directory service
// (LDAP) adds to a local group are not seen; ask getent if that matters.
func ownGroup(passwd, group string, uid, gid uint32) bool {
	users, err := os.ReadFile(passwd)
	if err != nil {
		return false
	}
	groups, err := os.ReadFile(group)
	if err != nil {
		return false
	}
	u, g := strconv.FormatUint(uint64(uid), 10), strconv.FormatUint(uint64(gid), 10)
	name := ""
	for line := range strings.Lines(string(users)) { // name:password:uid:gid:...
		f := strings.Split(strings.TrimSpace(line), ":")
		if strings.HasPrefix(f[0], "+") {
			return false // more users come from elsewhere (NIS)
		}
		if len(f) < 4 || f[3] != g {
			continue
		}
		if f[2] != u || name != "" {
			return false
		}
		name = f[0]
	}
	found := false
	for line := range strings.Lines(string(groups)) { // name:password:gid:members
		f := strings.Split(strings.TrimSpace(line), ":")
		if strings.HasPrefix(f[0], "+") {
			return false
		}
		if len(f) < 3 || f[2] != g {
			continue
		}
		if name == "" || f[0] != name || len(f) != 4 || f[3] != "" && f[3] != name {
			return false
		}
		found = true
	}
	return found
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
