//go:build !unix

package runner

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// checkTrusted on Windows requires a resolvable regular file. ACL ownership
// checks are not implemented; probes stay opt-in and allowlisted.
func checkTrusted(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDenied, err)
	}
	st, err := os.Stat(resolved)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDenied, err)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrDenied, resolved)
	}
	return nil
}

func isolate(*exec.Cmd) {}
