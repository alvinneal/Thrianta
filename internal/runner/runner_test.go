package runner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDenyByDefault(t *testing.T) {
	d := &Deny{}
	if _, err := d.Run(context.Background(), Cmd{Path: "/bin/true"}); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if d.Attempts() != 1 {
		t.Fatal(d.Attempts())
	}
}

func TestProbeChecks(t *testing.T) {
	p := NewProbe([]string{"git"})
	bad := []Cmd{
		{Path: "git", Args: []string{"--version"}},
		{Path: "/usr/bin/git", Args: []string{"status"}},
		{Path: "/usr/bin/git", Args: []string{"--version", "x"}},
		{Path: "/usr/bin/rm", Args: []string{"--version"}},
	}
	if runtime.GOOS == "windows" {
		bad = append(bad, Cmd{Path: `C:\x\git.cmd`, Args: []string{"--version"}})
	}
	for _, c := range bad {
		if _, err := p.Run(context.Background(), c); !errors.Is(err, ErrDenied) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if p.Runs() != 0 {
		t.Fatal("denied commands must not run")
	}
}

func TestProbeRunsWithEmptyEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fixture is POSIX-only")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "fakeagent")
	// prints its environment size and a token-looking value to check redaction
	os.WriteFile(script, []byte("#!/bin/sh\necho \"fakeagent 1.2.3 leak:[${THRIANTA_LEAK}] home:[${HOME}] gh\"\"p_abcdefghijklmnopqrstuvwxyz\"\n"), 0o755)
	t.Setenv("THRIANTA_LEAK", "x")
	p := NewProbe([]string{"fakeagent"})
	res, err := p.Run(context.Background(), Cmd{Path: script, Args: []string{"--version"}})
	if err != nil {
		t.Fatal(err)
	}
	// /bin/sh may add PWD/SHLVL/_ itself; the inherited variable must be absent
	if want := "fakeagent 1.2.3"; res.Output[:len(want)] != want {
		t.Fatal(res.Output)
	}
	if contains(res.Output, "gh"+"p_") {
		t.Fatal("token not redacted: " + res.Output)
	}
	if !contains(res.Output, "leak:[]") || !contains(res.Output, "home:[]") {
		t.Fatal("environment was inherited: " + res.Output)
	}
}

func TestProbeTimeoutAndBound(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "slow")
	os.WriteFile(script, []byte("#!/bin/sh\nyes aaaaaaaaaa | head -c 100000\nsleep 30\n"), 0o755)
	p := NewProbe([]string{"slow"})
	p.Timeout = 300e6
	res, err := p.Run(context.Background(), Cmd{Path: script, Args: []string{"--version"}})
	if err == nil {
		t.Fatal("expected timeout")
	}
	if len(res.Output) > 200 {
		t.Fatal("unbounded output")
	}
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }
