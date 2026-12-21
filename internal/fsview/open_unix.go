//go:build unix

package fsview

import (
	"io"
	"io/fs"
	"os"
	"syscall"
)

// openRegular opens p for reading without blocking on FIFOs and without
// acquiring a controlling terminal, then refuses anything that is not a
// regular file. The check is on the opened descriptor, so a path swapped
// between a stat and the open cannot slip a device or pipe through.
func openRegular(p string) (io.ReadCloser, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, &fs.PathError{Op: "open", Path: p, Err: ErrNotRegular}
	}
	return f, nil
}
