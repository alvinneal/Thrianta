//go:build !unix

package fsview

import (
	"io"
	"io/fs"
	"os"
)

// openRegular opens p and refuses anything that is not a regular file.
func openRegular(p string) (io.ReadCloser, error) {
	if st, err := os.Stat(p); err == nil && !st.Mode().IsRegular() {
		return nil, &fs.PathError{Op: "open", Path: p, Err: ErrNotRegular}
	}
	f, err := os.Open(p)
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
