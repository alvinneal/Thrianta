package platform

import (
	"context"
	"testing"
)

func TestResolverLinux(t *testing.T) {
	r := NewResolver(Linux, map[string]string{"HOME": "/home/alice", "PATH": "/usr/bin:relative:/home/alice/.local/bin:/usr/bin"})
	if r.ConfigDir() != "/home/alice/.config" || r.DataDir() != "/home/alice/.local/share" || r.ThriantaDataDir() != "/home/alice/.local/share/thrianta" {
		t.Fatal(r.ConfigDir(), r.DataDir())
	}
	if got := r.PathList(); len(got) != 2 || got[1] != "/home/alice/.local/bin" {
		t.Fatal(got)
	}
	cases := map[string]string{
		"~/.claude.json":                        "/home/alice/.claude.json",
		"${XDG_CONFIG_HOME}/Code/User/mcp.json": "/home/alice/.config/Code/User/mcp.json",
		"${COPILOT_HOME:-~/.copilot}/x.json":    "/home/alice/.copilot/x.json",
	}
	for in, want := range cases {
		if got, ok := r.Expand(in); !ok || got != want {
			t.Errorf("Expand(%q)=%q,%v want %q", in, got, ok, want)
		}
	}
	if _, ok := r.Expand("${OLLAMA_MODELS}"); ok {
		t.Error("unset var without default must not apply")
	}
	r2 := NewResolver(Linux, map[string]string{"HOME": "/home/alice", "XDG_CONFIG_HOME": "/cfg", "COPILOT_HOME": "/c"})
	if got, _ := r2.Expand("${COPILOT_HOME:-~/.copilot}/x"); got != "/c/x" {
		t.Error(got)
	}
	if r2.ConfigDir() != "/cfg" {
		t.Error(r2.ConfigDir())
	}
}

func TestResolverDarwin(t *testing.T) {
	r := NewResolver(Darwin, map[string]string{"HOME": "/Users/alice"})
	if r.ConfigDir() != "/Users/alice/Library/Application Support" || r.ThriantaDataDir() != "/Users/alice/Library/Application Support/Thrianta" {
		t.Fatal(r.ConfigDir())
	}
}

func TestResolverWindows(t *testing.T) {
	r := NewResolver(Windows, map[string]string{"UserProfile": `C:\Users\alice`, "APPDATA": `C:\Users\alice\AppData\Roaming`, "Path": `C:\Windows\System32;C:\Users\alice\.local\bin`, "PATHEXT": ".EXE;.CMD"})
	if r.Home() != "C:/Users/alice" || r.ConfigDir() != "C:/Users/alice/AppData/Roaming" || r.DataDir() != "C:/Users/alice/AppData/Local" {
		t.Fatal(r.Home(), r.ConfigDir(), r.DataDir())
	}
	if got, ok := r.Expand(`%APPDATA%\Claude\claude_desktop_config.json`); !ok || got != "C:/Users/alice/AppData/Roaming/Claude/claude_desktop_config.json" {
		t.Fatal(got)
	}
	if got, ok := r.Expand(`%LOCALAPPDATA%\x`); !ok || got != "C:/Users/alice/AppData/Local/x" {
		t.Fatal(got)
	}
	if got, ok := r.Expand(`~/.claude.json`); !ok || got != "C:/Users/alice/.claude.json" {
		t.Fatal(got)
	}
	if got := r.PathList(); len(got) != 2 || got[0] != "C:/Windows/System32" {
		t.Fatal(got)
	}
	if s := r.ExecutableSuffixes(); len(s) != 2 || s[0] != ".exe" {
		t.Fatal(s)
	}
	if r.ThriantaDataDir() != "C:/Users/alice/AppData/Local/Thrianta" {
		t.Fatal(r.ThriantaDataDir())
	}
}

func TestExtensionDirsAllOS(t *testing.T) {
	for _, goos := range []string{Linux, Darwin, Windows} {
		env := map[string]string{"HOME": "/home/a", "USERPROFILE": "C:/Users/a"}
		dirs := DefaultExtensionLocator().Dirs(NewResolver(goos, env))
		if len(dirs) < 5 {
			t.Errorf("%s: %d dirs", goos, len(dirs))
		}
		if len(KnownBinDirs(NewResolver(goos, env))) == 0 {
			t.Errorf("%s: no bin dirs", goos)
		}
	}
}

func TestNoopStubs(t *testing.T) {
	var n Noop
	if n.Available(context.Background()) == nil || n.Enforce(context.Background(), "x") == nil {
		t.Fatal("stubs must report not implemented")
	}
}

func TestHostListerSmoke(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	snap, err := HostProcessLister().List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Processes) == 0 {
		t.Fatal("no processes")
	}
}
