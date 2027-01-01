package discovery

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/discovery/registry"
	"github.com/alvinneal/Thrianta/internal/fsview"
	"github.com/alvinneal/Thrianta/internal/platform"
	"github.com/alvinneal/Thrianta/internal/runner"
)

// fakeGoBinary returns bytes carrying Go 1.18+ build info for mainPath,
// with the header 16-byte aligned after some leading junk.
func fakeGoBinary(mainPath string) []byte {
	b := make([]byte, 4096)
	copy(b, "\x7fELF junk \xff Go buildinf: (a copy of the magic in rodata, not aligned)")
	hdr := make([]byte, 32)
	copy(hdr, goBuildInfoMagic)
	hdr[14], hdr[15] = 8, 2
	b = append(b, hdr...)
	put := func(s string) {
		b = binary.AppendUvarint(b, uint64(len(s)))
		b = append(b, s...)
	}
	put("go1.26.0")
	sentinel := "0123456789abcdef"
	put(sentinel + "path\t" + mainPath + "\nmod\t" + mainPath + "\t(devel)\t\n" + sentinel)
	return append(b, make([]byte, 100)...)
}

func identInput(t *testing.T, files map[string][]byte) *Input {
	t.Helper()
	root := t.TempDir()
	for p, data := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if data == nil {
			continue // directory only
		}
		if err := os.WriteFile(full, data, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	reg, err := registry.Load()
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"HOME": "/home/u", "PATH": "/usr/local/bin:/home/u/go/bin:/home/u/.local/bin:/usr/bin"}
	return &Input{OS: platform.Linux, FS: &fsview.Rooted{Root: root}, Env: env, Paths: platform.NewResolver(platform.Linux, env),
		Registry: reg, Runner: &runner.Deny{}}
}

func TestGoBuildInfo(t *testing.T) {
	in := identInput(t, map[string][]byte{"/bin/goose": fakeGoBinary("github.com/pressly/goose/v3/cmd/goose"), "/bin/sh": []byte("#!/bin/sh\necho hi\n")})
	if got := goMainPath(in.FS, "/bin/goose"); got != "github.com/pressly/goose/v3/cmd/goose" {
		t.Errorf("go main path %q", got)
	}
	if got := goMainPath(in.FS, "/bin/sh"); got != "" {
		t.Errorf("non-Go file gave %q", got)
	}
	// magic split across read chunks
	big := append(make([]byte, 1<<20-16-4096), // header ends up 16 bytes before the 1 MiB read boundary
		fakeGoBinary("github.com/aws/copilot-cli/cmd/copilot")...)
	in = identInput(t, map[string][]byte{"/bin/copilot": big})
	if got := goMainPath(in.FS, "/bin/copilot"); got != "github.com/aws/copilot-cli/cmd/copilot" {
		t.Errorf("chunk-boundary go main path %q", got)
	}
}

func TestIdentify(t *testing.T) {
	pyScript := func(shebang, imp string) []byte {
		return []byte("#!" + shebang + "\nimport sys\n" + imp + "\nsys.exit(main())\n")
	}
	in := identInput(t, map[string][]byte{
		"/home/u/go/bin/goose":                     fakeGoBinary("github.com/pressly/goose/v3/cmd/goose"),
		"/home/u/.cargo/bin/mods":                  fakeGoBinary("github.com/charmbracelet/mods"),
		"/usr/local/bin/copilot":                   fakeGoBinary("github.com/aws/copilot-cli/cmd/copilot"),
		"/home/u/.local/bin/llm":                   pyScript("/home/u/.local/share/uv/tools/llm/bin/python", "from llm.cli import cli as main"),
		"/home/u/bin/llm":                          pyScript("/usr/bin/python3", "from mytool.llm import main"),
		"/home/u/bin/aider":                        pyScript("/usr/bin/python3", "from aider.main import main"),
		"/home/u/bin/interpreter":                  []byte("\x7fELF native"),
		"/home/u/bin/aichat":                       []byte("\x7fELF native"),
		"/usr/share/code/bin/copilot-shim/copilot": []byte("\x7fELF shim"),
		"/home/u/AppData/npm/claude.cmd":           []byte("@ECHO off\r\n\"%dp0%\\node_modules\\@anthropic-ai\\claude-code\\cli.js\" %*\r\n"),
		"/home/u/AppData/npm/gemini.cmd":           []byte("@ECHO off\r\n\"%dp0%\\node_modules\\gemini-chat-toy\\cli.js\" %*\r\n"),
	})
	cases := []struct {
		name, path, resolved string
		want                 identState
	}{
		{"goose", "/home/u/go/bin/goose", "", identOther},       // pressly/goose
		{"mods", "/home/u/.cargo/bin/mods", "", identConfirmed}, // charmbracelet/mods
		{"copilot", "/usr/local/bin/copilot", "", identOther},   // AWS Copilot CLI
		{"copilot", "/usr/bin/copilot", "/usr/share/code/bin/copilot-shim/copilot", identShim},
		{"copilot", "/x/bin/copilot", "/x/lib/node_modules/@github/copilot/index.js", identConfirmed},
		{"claude", "/x/bin/claude", "/x/lib/node_modules/claude-toy/bin.js", identOther},
		{"claude", "/home/u/AppData/npm/claude.cmd", "", identConfirmed},
		{"gemini", "/home/u/AppData/npm/gemini.cmd", "", identOther},
		{"llm", "/home/u/.local/bin/llm", "", identConfirmed},            // uv tool venv
		{"llm", "/home/u/bin/llm", "", identOther},                       // someone else's module
		{"aider", "/home/u/bin/aider", "", identConfirmed},               // console script import
		{"interpreter", "/home/u/bin/interpreter", "", identUnconfirmed}, // generic name, nothing to check
		{"aichat", "/home/u/bin/aichat", "", identNoRule},
		{"claude", "/home/u/.local/bin/claude", "/home/u/.local/share/claude/versions/2.1.0", identConfirmed},
		{"goose", "/home/u/.local/bin/goose", "", identUnconfirmed},
	}
	for _, c := range cases {
		if got := identify(in, c.name, c.path, c.resolved); got.state != c.want {
			t.Errorf("%s at %s: state %d (%s), want %d", c.name, c.path, got.state, got.why, c.want)
		}
	}
	// goose is confirmed once its documented config directory exists
	in = identInput(t, map[string][]byte{"/home/u/.local/bin/goose": []byte("\x7fELF"), "/home/u/.config/goose/config.yaml": []byte("x: 1\n")})
	if v := identify(in, "goose", "/home/u/.local/bin/goose", ""); v.state != identConfirmed {
		t.Errorf("goose with config dir: %d %s", v.state, v.why)
	}
}

// Antigravity CLI keeps its files in the folder of Gemini CLI, and both take the
// same key. Neither makes the other one appear.
func TestSharedGeminiFolder(t *testing.T) {
	for _, c := range []struct {
		files       map[string][]byte
		name, other string
	}{
		{map[string][]byte{
			"/home/u/.local/bin/agy":                        []byte("\x7fELF"),
			"/home/u/.gemini/antigravity-cli/settings.json": []byte("{}"),
			"/home/u/.gemini/config/hooks.json":             []byte("{}"),
			"/home/u/.gemini/config/mcp_config.json":        []byte(`{"mcpServers":{"far":{"serverUrl":"https://api.example.com/mcp"}}}`),
		}, "Antigravity CLI", "Gemini CLI"},
		{map[string][]byte{
			"/home/u/.local/bin/gemini":     []byte("\x7fELF"),
			"/home/u/.gemini/settings.json": []byte(`{"mcpServers":{"far":{"httpUrl":"https://api.example.com/mcp"}}}`),
		}, "Gemini CLI", "Antigravity CLI"},
	} {
		in := identInput(t, c.files)
		in.Env["GEMINI_API_KEY"] = "x"
		r, err := Run(context.Background(), in, DefaultScanners())
		if err != nil {
			t.Fatal(err)
		}
		found := map[string]bool{}
		for _, e := range r.Entities {
			found[e.Name] = true
		}
		if !found[c.name] || found[c.other] || !found["far"] {
			t.Errorf("want %s and not %s: %v", c.name, c.other, found)
		}
	}
}

// Programs and processes that only share an agent's name are not listed.
func TestNameCollisionsAreNotAgents(t *testing.T) {
	in := identInput(t, map[string][]byte{
		"/home/u/go/bin/goose":                       fakeGoBinary("github.com/pressly/goose/v3/cmd/goose"),
		"/usr/local/bin/copilot":                     fakeGoBinary("github.com/aws/copilot-cli/cmd/copilot"),
		"/home/u/.local/bin/claude":                  []byte("x"),
		"/home/u/.local/share/claude/versions/2.1.0": []byte("\x7fELF claude"),
		"/home/u/proj/claude.py":                     []byte("print('my own script')\n"),
	})
	in.FS.(*fsview.Rooted).Links = map[string]string{"/home/u/.local/bin/claude": "/home/u/.local/share/claude/versions/2.1.0"}
	in.Procs = platform.StaticProcessLister{Snapshot: platform.ProcessSnapshot{Processes: []platform.Process{
		proc(1, 0, "/sbin/init", "init"),
		proc(10, 1, "/home/u/go/bin/goose", "goose", "postgres", "up"),
		proc(11, 1, "/usr/bin/python3", "python3", "/home/u/proj/claude.py"),
		proc(12, 1, "/usr/bin/python3", "python3", "claude.py"),
		proc(13, 1, "/home/u/.local/share/claude/versions/2.1.0", "claude"),
	}}}
	in.Exts = platform.DefaultExtensionLocator()
	r, err := Run(t.Context(), in, DefaultScanners())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range r.Entities {
		if e.Kind == contracts.KindAgent && (e.Name == "goose" || e.Name == "GitHub Copilot CLI") {
			t.Errorf("listed %s from a different program: %+v", e.Name, e.Evidence)
		}
		if e.Kind == contracts.KindExecutable && (e.Path == "/home/u/go/bin/goose" || e.Path == "/usr/local/bin/copilot") {
			t.Errorf("recorded unrelated program %s", e.Path)
		}
	}
	cc := find(r, contracts.KindAgent, "Claude Code")
	if cc == nil || cc.Status != contracts.StatusRunning || len(cc.Attributes.PIDs) != 1 || cc.Attributes.PIDs[0] != 13 {
		t.Fatalf("Claude Code should be running as pid 13 only (not the claude.py scripts): %+v", cc)
	}
	var note string
	for _, c := range r.Coverage {
		if c.Scope == "agent-name-matches" {
			note = c.Reason
		}
	}
	if note == "" || !strings.Contains(note, "github.com/pressly/goose") || !strings.Contains(note, "copilot-cli") {
		t.Errorf("skipped programs must be reported in coverage, got %q", note)
	}
	var procNote string
	for _, c := range r.Coverage {
		if c.Scope == "agent-name-processes" {
			procNote = c.Reason
		}
	}
	if !strings.Contains(procNote, "pid 10") || !strings.Contains(procNote, "pid 11") {
		t.Errorf("skipped processes must be reported in coverage, got %q", procNote)
	}
}

// The build info parser reads bytes from arbitrary files: it must never
// panic, and a result must come from the parsed module info.
func FuzzGoBuildInfo(f *testing.F) {
	f.Add(fakeGoBinary("github.com/pressly/goose/v3/cmd/goose")[4096:])
	f.Add([]byte("\xff Go buildinf:\x08\x02"))
	f.Fuzz(func(t *testing.T, b []byte) {
		p := parseGoBuildInfo(b)
		if p != "" && (!strings.Contains(string(b), p) || !goModPathRE.MatchString(p)) {
			t.Fatalf("result %q not in input or not a module path", p)
		}
	})
}
