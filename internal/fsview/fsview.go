// Package fsview is the read-only filesystem view every scanner uses.
//
// Paths are "logical": slash-separated and absolute, with an optional drive
// prefix on Windows ("C:/Users/a/..."). The real host view maps them to OS
// paths directly; a rooted view maps them under a fixture directory so the
// same scanners run against testdata for any target OS on any host.
package fsview

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// FS is a read-only view. There are intentionally no write methods.
type FS interface {
	Stat(p string) (fs.FileInfo, error)
	Lstat(p string) (fs.FileInfo, error)
	ReadDir(p string) ([]fs.DirEntry, error)
	Open(p string) (io.ReadCloser, error)
	// EvalSymlinks resolves links in the final path element chain.
	EvalSymlinks(p string) (string, error)
}

// ErrNotRegular is returned when opening something that is not a regular
// file (FIFO, device, socket, directory). Reading those could block a scan
// forever or read unbounded data, so discovery never does.
var ErrNotRegular = errors.New("not a regular file")

// ErrTooLarge is returned by ReadFile when a file exceeds the limit.
var ErrTooLarge = errors.New("file too large")

// ReadFile reads at most max bytes; larger files yield ErrTooLarge.
func ReadFile(f FS, p string, max int64) ([]byte, error) {
	rc, err := f.Open(p)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: %w (limit %d bytes)", p, ErrTooLarge, max)
	}
	return b, nil
}

// Clean normalizes a logical path: forward slashes, cleaned, drive letters
// upper-cased.
func Clean(p string) string {
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "\\", "/")
	if len(p) >= 2 && p[1] == ':' {
		rest := p[2:]
		if rest == "" {
			rest = "/"
		}
		return strings.ToUpper(p[:1]) + ":" + path.Clean(rest)
	}
	return path.Clean(p)
}

// Join joins logical path elements.
func Join(elem ...string) string { return Clean(path.Join(elem...)) }

// Dir and Base on logical paths.
func Dir(p string) string  { return Clean(path.Dir(Clean(p))) }
func Base(p string) string { return path.Base(Clean(p)) }

// IsAbs reports whether a logical path is absolute (POSIX or drive form).
func IsAbs(p string) bool {
	p = strings.ReplaceAll(p, "\\", "/")
	return strings.HasPrefix(p, "/") || (len(p) >= 3 && p[1] == ':' && p[2] == '/')
}

// HasPrefixDir reports whether p is dir or inside dir (logical paths).
func HasPrefixDir(p, dir string) bool {
	p, dir = Clean(p), Clean(dir)
	if p == dir {
		return true
	}
	if !strings.HasSuffix(dir, "/") {
		dir += "/"
	}
	return strings.HasPrefix(p, dir)
}

// ---- host view ----

type hostFS struct{}

// Host returns the real, read-only view of the machine.
func Host() FS { return hostFS{} }

func osPath(p string) string { return filepath.FromSlash(p) }

func (hostFS) Stat(p string) (fs.FileInfo, error)      { return os.Stat(osPath(p)) }
func (hostFS) Lstat(p string) (fs.FileInfo, error)     { return os.Lstat(osPath(p)) }
func (hostFS) ReadDir(p string) ([]fs.DirEntry, error) { return os.ReadDir(osPath(p)) }
func (hostFS) Open(p string) (io.ReadCloser, error)    { return openRegular(osPath(p)) }
func (hostFS) EvalSymlinks(p string) (string, error) {
	r, err := filepath.EvalSymlinks(osPath(p))
	if err != nil {
		return "", err
	}
	return Clean(filepath.ToSlash(r)), nil
}

// ---- rooted view ----

// Rooted maps logical paths under a root directory: "/home/a" -> root/home/a,
// "C:/Users/a" -> root/C/Users/a. Links declares virtual symlinks (logical
// path -> logical target) so fixtures need no real symlinks, which git on
// Windows cannot check out reliably.
type Rooted struct {
	Root  string
	Links map[string]string
	// Unreadable marks logical paths that behave as permission-denied, so
	// fixtures can exercise coverage reporting on any host and as root.
	Unreadable map[string]bool
}

// real maps a logical path to the fixture path. self reports whether the
// operation reads the entry itself (open/readdir) rather than its metadata:
// like a real directory without read permission, an Unreadable dir can be
// stat'ed but not listed, and nothing below it is reachable.
func (r *Rooted) real(p string, self bool) (string, error) {
	p = Clean(p)
	if !IsAbs(p) {
		return "", &fs.PathError{Op: "resolve", Path: p, Err: fs.ErrInvalid}
	}
	for u := range r.Unreadable {
		if HasPrefixDir(p, u) && (self || Clean(u) != p) {
			return "", &fs.PathError{Op: "open", Path: p, Err: fs.ErrPermission}
		}
	}
	rel := p
	if len(p) >= 2 && p[1] == ':' {
		rel = "/" + p[:1] + p[2:]
	}
	return filepath.Join(r.Root, filepath.FromSlash(rel)), nil
}

func (r *Rooted) follow(p string) (string, error) {
	p = Clean(p)
	for i := 0; i < 40; i++ {
		t, ok := r.Links[p]
		if !ok {
			return p, nil
		}
		if !IsAbs(t) {
			t = Join(Dir(p), t)
		}
		p = Clean(t)
	}
	return "", &fs.PathError{Op: "readlink", Path: p, Err: errors.New("too many links")}
}

func (r *Rooted) Stat(p string) (fs.FileInfo, error) {
	t, err := r.follow(p)
	if err != nil {
		return nil, err
	}
	rp, err := r.real(t, false)
	if err != nil {
		return nil, err
	}
	return os.Stat(rp)
}

func (r *Rooted) Lstat(p string) (fs.FileInfo, error) {
	if _, ok := r.Links[Clean(p)]; ok {
		return linkInfo{name: Base(p)}, nil
	}
	rp, err := r.real(p, false)
	if err != nil {
		return nil, err
	}
	return os.Lstat(rp)
}

func (r *Rooted) ReadDir(p string) ([]fs.DirEntry, error) {
	t, err := r.follow(p)
	if err != nil {
		return nil, err
	}
	rp, err := r.real(t, true)
	if err != nil {
		return nil, err
	}
	return os.ReadDir(rp)
}

func (r *Rooted) Open(p string) (io.ReadCloser, error) {
	t, err := r.follow(p)
	if err != nil {
		return nil, err
	}
	rp, err := r.real(t, true)
	if err != nil {
		return nil, err
	}
	return openRegular(rp)
}

func (r *Rooted) EvalSymlinks(p string) (string, error) {
	t, err := r.follow(p)
	if err != nil {
		return "", err
	}
	if _, err := r.Stat(t); err != nil {
		return "", err
	}
	return t, nil
}

type linkInfo struct{ name string }

func (l linkInfo) Name() string       { return l.name }
func (l linkInfo) Size() int64        { return 0 }
func (l linkInfo) Mode() fs.FileMode  { return fs.ModeSymlink | 0o777 }
func (l linkInfo) ModTime() time.Time { return time.Time{} }
func (l linkInfo) IsDir() bool        { return false }
func (l linkInfo) Sys() any           { return nil }
