//go:build unix

package runner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestProbeRefusesWritableBinaries(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "git")
	os.WriteFile(bin, []byte("#!/bin/sh\necho git version 1\n"), 0o755)
	p := NewProbe([]string{"git"})

	os.Chmod(bin, 0o777) // world-writable binary
	if _, err := p.Run(context.Background(), Cmd{Path: bin, Args: []string{"--version"}}); !errors.Is(err, ErrDenied) {
		t.Errorf("world-writable binary probed: %v", err)
	}
	os.Chmod(bin, 0o755)
	os.Chmod(dir, 0o777) // world-writable directory, no sticky bit
	defer os.Chmod(dir, 0o700)
	if _, err := p.Run(context.Background(), Cmd{Path: bin, Args: []string{"--version"}}); !errors.Is(err, ErrDenied) {
		t.Errorf("binary in world-writable dir probed: %v", err)
	}
	os.Chmod(dir, 0o700)
	if res, err := p.Run(context.Background(), Cmd{Path: bin, Args: []string{"--version"}}); err != nil || res.Output != "git version 1" {
		t.Errorf("trusted binary: %v %+v", err, res)
	}
	if p.Runs() != 1 {
		t.Errorf("refused probes must not execute: runs=%d", p.Runs())
	}
}

func TestProbeKillsChildrenOnTimeout(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "child.pid")
	bin := filepath.Join(dir, "node")
	// the child records its pid, then the parent hangs
	os.WriteFile(bin, []byte("#!/bin/sh\n/bin/sleep 30 &\necho $! > "+marker+"\nwait\n"), 0o755)
	p := NewProbe([]string{"node"})
	p.Timeout = 300 * time.Millisecond
	start := time.Now()
	_, err := p.Run(context.Background(), Cmd{Path: bin, Args: []string{"--version"}})
	if err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("timeout not enforced: %v after %v", err, time.Since(start))
	}
	b, rerr := os.ReadFile(marker)
	if rerr != nil {
		t.Skip("child did not start:", rerr)
	}
	var pid int
	for _, c := range strings.TrimSpace(string(b)) {
		pid = pid*10 + int(c-'0')
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if syscall.Kill(pid, 0) != nil {
			return // gone
		}
		time.Sleep(50 * time.Millisecond)
	}
	syscall.Kill(pid, syscall.SIGKILL)
	t.Fatalf("child process %d outlived the probe timeout", pid)
}
