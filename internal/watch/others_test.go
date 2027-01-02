package watch

import (
	"encoding/json"
	"testing"
)

func TestDocuments(t *testing.T) {
	for _, x := range []struct {
		tool, arg    string
		doc, unknown bool
	}{
		{"Read", "/p/README.md", true, false},
		{"Read", "/p/LICENSE", true, false},
		{"Read", "/p/main.go", false, false},
		{"Read", "/p/node_modules/x/index.js", true, false},
		{"Read", "/home/u/Downloads/tool.py", true, false},
		{"Read", "/p/plan.PDF", false, true},
		{"Read", "/home/u/.claude/projects/p/memory/MEMORY.md", false, false},
		{"Bash", "cat docs/a.md", true, false},
		{"Bash", "sed -n 1,20p notes.txt | head", true, false},
		{"Bash", "cat main.go", false, false},
		{"Bash", "pandoc -t plain offer.docx", true, false},
		{"Bash", "pdftotext a.pdf -", true, false},
		{"Bash", "cp shot.png /tmp/", false, false},
		{"Bash", "ls docs/a.md", false, false},
	} {
		k := "file_path"
		if x.tool == "Bash" {
			k = "command"
		}
		in, _ := json.Marshal(map[string]string{k: x.arg})
		_, m, err := Ask(Call{Tool: x.tool, Input: in, Cwd: "/p", Home: "/home/u"}, Memory{})
		if err != nil || m.Document != x.doc || m.Unreadable != x.unknown || m.Outside {
			t.Errorf("%s: %v %+v", x.arg, err, m)
		}
	}
}

func TestInstallsNew(t *testing.T) {
	for _, x := range []struct {
		command, said string
		careful, ask  bool
	}{
		{"npm install left-pad", "", false, false},
		{"npm install left-pad", "fix the tests", true, true},
		{"npm install left-pad@1.2.3", "please add left-pad.", true, false},
		{"npm install @acme/kit@2", "use @acme/kit", true, false},
		{"npm install pad", "please add left-pad", true, true}, // only a part of a name
		{"npm install", "", true, false},
		{"npm test", "", true, false},
		{"pip install 'requests>=2'", "we need requests", true, false},
		{"pip install evil", "we need requests", true, true},
		{"pip install .", "", true, false},
		{"npx -y tool", "", true, true},
		{"brew install jq", "install jq", true, false},
		{"go get example.com/x", "", true, true},
	} {
		in, _ := json.Marshal(map[string]string{"command": x.command})
		l, _, err := Ask(Call{Tool: "Bash", Input: in, Cwd: "/p", Home: "/home/u"}, Memory{Careful: x.careful, Said: x.said})
		got := false
		for _, w := range l {
			got = got || w.Rule == "after-orders"
		}
		if err != nil || got != x.ask {
			t.Errorf("%q after %q: %v %v", x.command, x.said, l, err)
		}
	}
}
