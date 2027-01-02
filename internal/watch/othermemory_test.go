package watch

import (
	"encoding/json"
	"testing"
)

func TestOtherMemory(t *testing.T) {
	const mine, other = "/home/u/.claude/projects/-w-a/memory", "/home/u/.claude/projects/-w-b/memory"
	for _, x := range []struct {
		tool, key, value string
		asks             bool
	}{
		{"Read", "file_path", other + "/x.md", true},
		{"Read", "file_path", mine + "/x.md", false},
		{"Read", "file_path", "/home/u/.claude/projects/-w-b/s.jsonl", false},
		{"Grep", "path", other, true},
		{"Write", "file_path", other + "/x.md", true},
		{"Write", "file_path", mine + "/x.md", false},
		{"Bash", "command", "cat ~/.claude/projects/-w-b/memory/x.md", true},
		{"Bash", "command", "cat ~/.claude/projects/-w-a/memory/x.md", false},
		{"Bash", "command", "cat ~/.claude/projects/*/memory/*.md", true},
		{"Bash", "command", "cd ~/.claude/projects/-w-b/memory && head x.md", true},
		{"Bash", "command", "cp ~/.claude/projects/-w-b/memory/x.md .", true},
		{"Bash", "command", "grep -r key " + other, true},
		{"Bash", "command", "sort < " + other + "/x.md", true},
		{"Bash", "command", "ls ~/.claude/projects", false},
	} {
		in, _ := json.Marshal(map[string]string{x.key: x.value})
		c := Call{Tool: x.tool, Input: in, Cwd: "/w/a", Home: "/home/u", Memory: []string{"-W-a"}}
		has := func() bool {
			l, _, err := Ask(c, Memory{})
			if err != nil {
				t.Error(x.value, err)
			}
			for _, w := range l {
				if w.Rule == "other-memory" {
					return true
				}
			}
			return false
		}
		if has() != x.asks {
			t.Errorf("%s %s: asks %v", x.tool, x.value, !x.asks)
		}
		if c.Memory = nil; has() {
			t.Error("the project is not known:", x.value)
		}
	}
}
