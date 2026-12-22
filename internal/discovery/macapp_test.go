package discovery

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/fsview"
	"github.com/alvinneal/Thrianta/internal/platform"
	"github.com/alvinneal/Thrianta/internal/runner"
)

func runMac(t *testing.T, snap platform.ProcessSnapshot) *Result {
	t.Helper()
	in, _ := fixtureInput(t, "darwin")
	in.Procs = platform.StaticProcessLister{Snapshot: snap}
	r, err := Run(context.Background(), in, DefaultScanners())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

const vscodeApp = "/Applications/Visual Studio Code.app"

func TestMacAppsInstalled(t *testing.T) {
	a := agentsByCategory(runMac(t, platform.ProcessSnapshot{}))
	if e := a["Claude Desktop"]; e.Path != "/Applications/Claude.app" || e.Version != "1.2.3" || e.Status != contracts.StatusPresent {
		t.Errorf("Claude Desktop: %+v", e)
	}
	// VS Code has no 'code' on PATH until the user installs it
	if e := a["Visual Studio Code"]; e.Path != vscodeApp || e.Version != "1.110.0" {
		t.Errorf("VS Code: %+v", e)
	}
	if e := a["Cursor"]; e.Path != "/Users/alice/Applications/Renamed Editor.app" || e.Status != contracts.StatusPresent {
		t.Errorf("Cursor in a renamed folder: %+v", e)
	}
}

func TestMacDesktopAppsRunning(t *testing.T) {
	r := runMac(t, platform.ProcessSnapshot{Processes: []platform.Process{
		proc(1, 0, "/sbin/launchd", "/sbin/launchd"),
		proc(10, 1, "/Applications/Claude.app/Contents/MacOS/Claude", "/Applications/Claude.app/Contents/MacOS/Claude"),
		proc(11, 10, "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper", "Claude Helper", "--type=gpu-process"),
		proc(12, 10, "/opt/homebrew/Cellar/node/23.1.0/bin/node", "node", "/Users/alice/.npm/_npx/1/node_modules/@modelcontextprotocol/server-slack/dist/index.js"),
		// older releases name the main program Electron
		proc(20, 1, vscodeApp+"/Contents/MacOS/Electron", vscodeApp+"/Contents/MacOS/Electron"),
		proc(21, 20, vscodeApp+"/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)", "Code Helper (Plugin)"),
		proc(22, 21, "/Users/alice/.vscode/extensions/openai.chatgpt-1.0.0/bin/codex", "codex", "app-server"),
		// a desktop app that shares its name with a CLI, apart from case
		proc(30, 1, "/Applications/Codex.app/Contents/MacOS/Codex", "/Applications/Codex.app/Contents/MacOS/Codex"),
	}})
	a := agentsByCategory(r)
	if e := a["Claude Desktop"]; e.Status != contracts.StatusRunning || len(e.Attributes.PIDs) != 1 || e.Attributes.PIDs[0] != 10 {
		t.Errorf("Claude Desktop: %+v", e)
	}
	if e := a["Claude Code"]; e.Status == contracts.StatusRunning {
		t.Errorf("Claude Desktop was counted as Claude Code: %+v", e)
	}
	if e := find(r, contracts.KindMCPServer, "slack"); e == nil || e.Status != contracts.StatusRunning {
		t.Errorf("server configured in Claude Desktop: %+v", e)
	}
	if e := a["Visual Studio Code"]; e.Status != contracts.StatusRunning {
		t.Errorf("VS Code: %+v", e)
	}
	for _, pid := range a["Codex CLI"].Attributes.PIDs {
		if pid == 30 {
			t.Error("Codex.app was counted as the Codex CLI")
		}
	}
	noted := false
	for _, c := range r.Coverage {
		noted = noted || (c.Scope == "agent-name-processes" && strings.Contains(c.Reason, "/Applications/Codex.app"))
	}
	if !noted {
		t.Error("the skipped desktop application must be reported in coverage")
	}
}

// Claude Desktop keeps its own copy of the Claude Code program, which is
// also an application folder.
func TestMacClaudeCodeInsideAppFolder(t *testing.T) {
	exe := "/Users/alice/Library/Application Support/Claude/claude-code/2.1.300/claude.app/Contents/MacOS/claude"
	snap := platform.ProcessSnapshot{Processes: []platform.Process{
		proc(1, 0, "/sbin/launchd", "/sbin/launchd"), proc(10, 1, exe, exe),
	}}
	r := runMac(t, snap)
	a := agentsByCategory(r)
	if a["Claude Code"].Status != contracts.StatusRunning || a["Claude Desktop"].Status == contracts.StatusRunning {
		t.Errorf("code %q, desktop %q", a["Claude Code"].Status, a["Claude Desktop"].Status)
	}
	// the version is the application's, not that of the installed program
	copied := false
	for _, e := range r.Entities {
		copied = copied || (e.Kind == contracts.KindExecutable && e.Path == exe && e.Version == "2.1.354")
	}
	if !copied {
		t.Error("the running copy must be listed with the version in its Info.plist")
	}
	if e := a["Claude Code"]; e.Path != "/Users/alice/.local/bin/claude" {
		t.Errorf("an installed Claude Code keeps its path, got %q", e.Path)
	}

	// without an installed program, the copy is the agent's program
	in, _ := fixtureInput(t, "darwin")
	in.Procs = platform.StaticProcessLister{Snapshot: snap}
	only := agentsByCategory(scanOne(t, ProcessScanner{}, in, &Result{}))["Claude Code"]
	if only.Path != exe || only.Version != "2.1.354" {
		t.Errorf("only copy: path %q, version %q", only.Path, only.Version)
	}
}

// Dia is a browser with its own agent. Bundle identifier as on a real Mac.
func TestMacDia(t *testing.T) {
	const dia = "/Applications/Dia.app/Contents/"
	server := dia + "Resources/agent-server-resources/dist/agent-server"
	a := agentsByCategory(runMac(t, platform.ProcessSnapshot{Processes: []platform.Process{
		proc(1, 0, "/sbin/launchd", "/sbin/launchd"),
		proc(10, 1, dia+"MacOS/Dia", dia+"MacOS/Dia"),
		proc(11, 10, server, server, "--app-name", "Dia"),
	}}))
	if e := a["Dia"]; e.Status != contracts.StatusRunning || e.Path != "/Applications/Dia.app" || len(e.Attributes.PIDs) != 1 {
		t.Errorf("Dia: %+v", e)
	}
}

func TestMacLocalModelClients(t *testing.T) {
	ollama := "/Applications/Ollama.app/Contents/Resources/ollama"
	webkit := "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"
	chrome := "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
	python := "/Library/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python"
	conn := func(pid int32) platform.Conn {
		return platform.Conn{PID: pid, RemoteAddr: "127.0.0.1", RemotePort: 11434}
	}
	r := runMac(t, platform.ProcessSnapshot{
		Processes: []platform.Process{
			proc(1, 0, "/sbin/launchd", "/sbin/launchd"),
			proc(10, 1, ollama, ollama, "serve"),
			proc(20, 1, webkit, webkit),
			proc(30, 1, chrome, chrome),
			proc(31, 30, "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper", "Google Chrome Helper"),
			proc(40, 1, python, python, "/Users/alice/bots/summarize.py"),
		},
		Listeners: []platform.Listener{{PID: 10, Addr: "127.0.0.1", Port: 11434}},
		Conns:     []platform.Conn{conn(20), conn(31), conn(40)},
	})
	var inferred []string
	for name, e := range agentsByCategory(r) {
		if e.Attributes.Category == "unrecognized" {
			inferred = append(inferred, name)
		}
	}
	if len(inferred) != 1 || inferred[0] != "summarize (python)" {
		t.Errorf("only the script is an agent, got %q", inferred)
	}
}

type recordRunner struct{ paths []string }

func (r *recordRunner) Run(_ context.Context, c runner.Cmd) (runner.Result, error) {
	r.paths = append(r.paths, c.Path)
	return runner.Result{}, nil
}

// Running macOS's placeholder git opens an install dialog.
func TestMacProbeSkipsXcodeStubs(t *testing.T) {
	in, _ := fixtureInput(t, "darwin")
	rec := &recordRunner{}
	in.Runner, in.ProbeVersions = rec, true
	r := scanOne(t, ExecutableScanner{}, in, &Result{})
	if find(r, contracts.KindExecutable, "git") == nil {
		t.Fatal("git must still be listed")
	}
	if len(rec.paths) == 0 {
		t.Fatal("nothing was probed")
	}
	for _, p := range rec.paths {
		if p == "/usr/bin/git" {
			t.Error("the placeholder was run")
		}
	}
}

// Vendors rename applications: Cursor 3.x ships as "Grok Build.app", whose
// program and bundle identifier are still Cursor's.
func TestMacAppRecognizedByBundleID(t *testing.T) {
	const app = "/Users/alice/Applications/Renamed Editor.app"
	r := runMac(t, platform.ProcessSnapshot{Processes: []platform.Process{
		proc(1, 0, "/sbin/launchd", "/sbin/launchd"),
		proc(10, 1, app+"/Contents/MacOS/Cursor", app+"/Contents/MacOS/Cursor"),
	}})
	e := agentsByCategory(r)["Cursor"]
	if e.Status != contracts.StatusRunning || e.Path != app || e.Version != "3.35.11" {
		t.Errorf("Cursor: %+v", e)
	}
}

func TestMacInstallLayouts(t *testing.T) {
	r := runMac(t, platform.ProcessSnapshot{})
	for name, want := range map[string]struct {
		version string
		origin  contracts.InstallOrigin
	}{
		"aider":    {"0.86.1", contracts.InstallPip},
		"amp":      {"", contracts.InstallUnknown}, // curl installer, ~/.amp/bin
		"droid":    {"", contracts.InstallUnknown}, // curl installer, confirmed by ~/.factory
		"OpenCode": {"", contracts.InstallVendorInstaller},
		"crush":    {"1.1.0", contracts.InstallBrew},
	} {
		e, ok := agentsByCategory(r)[name]
		if !ok || e.Version != want.version || e.InstallOrigin != want.origin {
			t.Errorf("%s: found=%v version=%q origin=%q", name, ok, e.Version, e.InstallOrigin)
		}
	}
	if e := find(r, contracts.KindExecutable, "ollama"); e == nil || e.Version != "0.9.0" {
		t.Errorf("Homebrew version: %+v", e)
	}
}

func TestReadAppInfoRejectsOddValues(t *testing.T) {
	for v, want := range map[string]string{"1.2.3": "1.2.3", "1.2 \x1b[31m": "", "latest": "", "": ""} {
		root := t.TempDir()
		dir := filepath.Join(root, "Applications", "A.app", "Contents")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		body := "<plist><dict><key>CFBundleIdentifier</key><string>bad id\n</string><key>CFBundleShortVersionString</key><string>" + v + "</string></dict></plist>"
		if err := os.WriteFile(filepath.Join(dir, "Info.plist"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		info, ok := readAppInfo(&Input{FS: &fsview.Rooted{Root: root}}, "/Applications/A.app")
		if !ok || info.version != want || info.bundleID != "" {
			t.Errorf("version %q: %+v %v, want %q", v, info, ok, want)
		}
	}
}

func TestPlistStrings(t *testing.T) {
	const k = "<plist><dict><key>CFBundleShortVersionString</key>"
	for in, want := range map[string]string{
		k + "<string>1.2.3</string></dict></plist>": "1.2.3",
		// a non-string value must not pair the key with a later string
		k + "<integer>1</integer><string>9</string></dict></plist>":                                                               "",
		"<plist><dict><key>Other</key><array><string>7</string></array><key>CFBundleShortVersionString</key><string>2.0</string>": "2.0",
		"bplist00\xd4\x01\x02": "", "": "", k: "",
	} {
		if got := plistStrings([]byte(in), "CFBundleShortVersionString")["CFBundleShortVersionString"]; got != want {
			t.Errorf("plistStrings(%q) = %q, want %q", in, got, want)
		}
	}
}
