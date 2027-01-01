//go:build !windows

package audit

import (
	"fmt"
	"os"
)

func ensureMode(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(path, 0o600); err != nil {
			return fmt.Errorf("audit: tighten mode of %s: %w", path, err)
		}
	}
	return nil
}
