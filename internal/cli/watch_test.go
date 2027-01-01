package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWatch(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "events.jsonl")
	const line = `{"v":1,"seq":3,"class":"file.open_write","source":"kernel","sandbox_id":"b","flags":0,"proc":{"tgid":5,"ppid":1,"exe":{"text":"/usr/bin/sh"},"argv":[],"start_time":1},"target":{"file":{"path":{"text":"/home/a/.zshrc"},"mode":0}}}`
	run := func(content string, args ...string) (string, string, int) {
		t.Helper()
		if err := os.WriteFile(log, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errw bytes.Buffer
		code := New(&out, &errw, map[string]string{"HOME": dir}).Run(append([]string{"watch", log}, args...))
		return out.String(), errw.String(), code
	}
	if out, _, code := run(line + "\n"); code != 0 || !strings.Contains(out, "high") || !strings.Contains(out, ".zshrc") {
		t.Error(code, out)
	}
	out, _, _ := run(line, "--json")
	var w struct {
		Level, Rule string
		Event       int
	}
	if err := json.Unmarshal([]byte(out), &w); err != nil || w.Rule != "shell-start" || w.Event != 3 {
		t.Error(err, out)
	}
	if out, _, code := run(""); code != 0 || !strings.Contains(out, "not proof") {
		t.Error(code, out)
	}
	// Damaged input fails, but only after the warnings of the rest.
	if out, errw, code := run("x\n" + line); code != 1 || !strings.Contains(out, "high") || !strings.Contains(errw, "1 of 2 lines") {
		t.Error(code, out, errw)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Error("it wrote something:", ents)
	}
}
