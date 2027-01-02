package cli

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/testfixture"
)

func TestSafeWriter(t *testing.T) {
	var b bytes.Buffer
	w := newSafeWriter(&b)
	evil := "srv\x1b[2J\x1b]0;pwned\x07\r\u202egnp.exe\u009b31m ok\n\tnext é 世界"
	// write byte by byte to exercise runes split across writes
	for i := 0; i < len(evil); i++ {
		w.Write([]byte{evil[i]})
	}
	got := b.String()
	for _, bad := range []string{"\x1b", "\x07", "\r", "\u202e", "\u009b"} {
		if strings.Contains(got, bad) {
			t.Errorf("unsafe %q survived in %q", bad, got)
		}
	}
	if !strings.Contains(got, `\u001b[2J`) || !strings.Contains(got, `\u202e`) || !strings.Contains(got, "\n\tnext é 世界") {
		t.Errorf("unexpected output %q", got)
	}

	// JSON keeps its meaning: the escaped text decodes to the original
	b.Reset()
	enc, _ := json.Marshal(map[string]string{"name": evil})
	newSafeWriter(&b).Write(enc)
	var back map[string]string
	if err := json.Unmarshal(b.Bytes(), &back); err != nil || back["name"] != evil {
		t.Fatalf("JSON round trip changed data: %v %q", err, back["name"])
	}
}

func TestCLIOutputNeutralizesEscapes(t *testing.T) {
	var out bytes.Buffer
	a := &App{Out: &out, Err: &out}
	a.Out = newSafeWriter(a.Out)
	a.Out.Write([]byte("agent \x1b[31mred\x1b[0m\n"))
	if strings.Contains(out.String(), "\x1b") {
		t.Fatal("escape reached the terminal")
	}
}

// A hostile config cannot reach the terminal with escape sequences, in any
// command's text output.
func TestHostileConfigNamesEndToEnd(t *testing.T) {
	dd := t.TempDir()
	dir := testfixture.CopyTree(t, filepath.Join(testfixture.RepoRoot(t), "testdata", "home", "linux"))
	writeFile(t, dir, "/home/alice/.copilot/mcp-config.json",
		`{"mcpServers":{"ok\u001b[2K\u001b[1Aevil\u202e":{"command":"npx","args":["-y","pkg\u001b]52;c;Y2F0\u0007"]}}}`)
	fx := testfixture.LoadDir(t, dir)
	mustRun(t, fixtureApp(t, dd, fx, nil), "scan")
	seen := false
	defer func() {
		if !seen {
			t.Error("hostile server name never appeared in output; test is vacuous")
		}
	}()
	for _, args := range [][]string{{"inventory", "list"}, {"graph"}, {"graph", "--format", "dot"}, {"coverage"}, {"changes"}, {"inventory", "show", "pkg"}, {"inventory", "list", "--json"}} {
		r := runCLI(t, fixtureApp(t, dd, fx, nil), args...)
		all := r.out + r.err
		seen = seen || strings.Contains(all, `evil\u202e`)
		if strings.ContainsAny(all, "\x1b\x07\u202e") {
			t.Errorf("%v: control character reached the terminal: %q", args, all)
		}
	}
}

// A name with line breaks must not print lines that look like other entries.
func TestNamesCannotForgeLines(t *testing.T) {
	const name = "x\n\nAGENTS (1): forged\n  0123456789ab\tFake Agent"
	inv := contracts.Inventory{Entities: []contracts.Entity{contracts.NewEntity(contracts.KindMCPServer, "mcp|a|x", name)}}
	inv.Entities[0].Attributes.Args = []string{"a\nb"}
	singleLines(&inv)
	var buf bytes.Buffer
	newView(inv).renderList(&buf, inv.Entities, true)
	for _, l := range strings.Split(buf.String(), "\n") {
		if strings.HasPrefix(l, "AGENTS") || strings.HasPrefix(l, "  0123456789ab") {
			t.Errorf("forged line %q", l)
		}
	}
	if d := describeChange(contracts.ChangeEvent{Type: contracts.ChangeAdded, Field: "edge", After: name}); strings.Contains(d, "\n") {
		t.Errorf("forged change %q", d)
	}
}
