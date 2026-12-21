//go:build unix

package fsview

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestHostRefusesFIFOAndDevices(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "settings.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("mkfifo unsupported:", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ReadFile(Host(), filepath.ToSlash(fifo), 1<<20)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Fatalf("fifo: want ErrNotRegular, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reading a FIFO blocked: a planted pipe could hang every scan")
	}
	for _, dev := range []string{"/dev/zero", "/dev/null"} {
		if _, err := ReadFile(Host(), dev, 1<<20); !errors.Is(err, ErrNotRegular) {
			t.Errorf("%s: want ErrNotRegular, got %v", dev, err)
		}
	}
	if _, err := ReadFile(Host(), filepath.ToSlash(dir), 1<<20); err == nil {
		t.Error("directory opened as a file")
	}
}
