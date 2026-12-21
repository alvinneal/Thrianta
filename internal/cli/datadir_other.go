//go:build !unix

package cli

import (
	"fmt"
	"os"
	"path/filepath"
)

// secureDataDir creates the data dir. On Windows the default location under
// %LOCALAPPDATA% inherits a per-user ACL; files are created owner-only.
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
	for _, f := range []string{"thrianta.db", "audit.jsonl"} {
		if fi, err := os.Lstat(filepath.Join(d, f)); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symlink; refusing to write through it", filepath.Join(d, f))
		}
	}
	return nil
}
