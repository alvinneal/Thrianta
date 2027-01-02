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

// Only a group that the user is alone in may write.
func TestOwnGroup(t *testing.T) {
	const passwd = "root:x:0:0:root:/root:/bin/sh\nann:x:1000:1000::/home/ann:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\n"
	dir := t.TempDir()
	p, g := filepath.Join(dir, "passwd"), filepath.Join(dir, "group")
	for _, c := range []struct {
		name, passwd, group string
		gid                 uint32
		want                bool
	}{
		{"own group", passwd, "root:x:0:\nann:x:1000:\n", 1000, true},
		{"the user is listed too", passwd, "ann:x:1000:ann\n", 1000, true},
		{"another member", passwd, "ann:x:1000:bob\n", 1000, false},
		{"the user and another", passwd, "ann:x:1000:ann,bob\n", 1000, false},
		{"main group of another", passwd + "eve:x:1002:1000::/:/bin/sh\n", "ann:x:1000:\n", 1000, false},
		{"second name, same ids", passwd + "eve:x:1000:1000::/:/bin/sh\n", "ann:x:1000:\n", 1000, false},
		{"shared group", "ann:x:1000:100::/:/bin/sh\n", "users:x:100:\n", 100, false},
		{"not the main group", passwd, "ann:x:1000:\ndocker:x:999:ann\n", 999, false},
		{"group of another user", passwd, "ann:x:1000:\nbob:x:1001:\n", 1001, false},
		{"group listed twice", passwd, "ann:x:1000:\nall:x:1000:bob\n", 1000, false},
		{"unknown group", passwd, "root:x:0:\n", 1000, false},
		{"unknown user", "root:x:0:0::/:/bin/sh\n", "ann:x:1000:\n", 1000, false},
		{"cut line", passwd, "ann:x:1000\n", 1000, false},
		{"users from NIS", passwd + "+::::::\n", "ann:x:1000:\n", 1000, false},
		{"groups from NIS", passwd, "ann:x:1000:\n+:::\n", 1000, false},
		{"empty", "", "", 1000, false},
	} {
		os.WriteFile(p, []byte(c.passwd), 0o600)
		os.WriteFile(g, []byte(c.group), 0o600)
		if got := ownGroup(p, g, 1000, c.gid); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	if ownGroup(p, filepath.Join(dir, "none"), 1000, 1000) || ownGroup(filepath.Join(dir, "none"), g, 1000, 1000) {
		t.Error("a missing file")
	}
}

func TestCheckTrustedModes(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "x")
	if err := os.WriteFile(bin, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(bin, &st); err != nil {
		t.Fatal(err)
	}
	own := ownGroup("/etc/passwd", "/etc/group", uint32(os.Getuid()), st.Gid)
	t.Log("alone in the group:", own)
	for _, c := range []struct {
		dir, file os.FileMode
		want      bool
	}{
		{0o755, 0o755, true}, {0o775, 0o775, own}, {0o755, 0o775, own}, {0o775, 0o755, own},
		{0o777, 0o755, false}, {0o755, 0o777, false}, {0o755, 0o702, false},
		{0o777 | os.ModeSticky, 0o755, true}, {0o755, 0o777 | os.ModeSticky, false},
	} {
		os.Chmod(dir, c.dir)
		os.Chmod(bin, c.file)
		if err := checkTrusted(bin); (err == nil) != c.want {
			t.Errorf("folder %v, file %v: %v", c.dir, c.file, err)
		}
	}
	os.Chmod(dir, 0o700)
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
