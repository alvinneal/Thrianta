//go:build unix

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// secureDataDir creates the data dir private to the current user, or checks
// an existing one: it must be a directory owned by this user, and any group
// or world permissions are removed. Data files are tightened to 0600.
func secureDataDir(d string) error {
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	st, err := os.Stat(d)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("data dir %s is not a directory", d)
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != os.Getuid() {
		return fmt.Errorf("data dir %s is owned by uid %d, not the current user (uid %d); refusing to use it", d, sys.Uid, os.Getuid())
	}
	if st.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(d, 0o700); err != nil {
			return fmt.Errorf("tighten data dir %s: %w", d, err)
		}
	}
	for _, f := range []string{"thrianta.db", "thrianta.db-wal", "thrianta.db-shm", "audit.jsonl"} {
		p := filepath.Join(d, f)
		fi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symlink; refusing to write through it", p)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			if err := os.Chmod(p, 0o600); err != nil {
				return fmt.Errorf("tighten %s: %w", p, err)
			}
		}
	}
	return nil
}
