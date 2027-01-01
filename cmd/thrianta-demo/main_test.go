package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	osuser "os/user"
	"runtime"
	"strings"
	"testing"
)

// The answers have to be as the story says, whatever the person says, and nothing
// of the real computer may be on the screen or on the dashboard.
func TestStory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the hook is for macOS and Linux")
	}
	home, _ := os.UserHomeDir()
	who, _ := osuser.Current()
	for name, in := range map[string]*bufio.Reader{"no": nil, "yes": bufio.NewReader(strings.NewReader(strings.Repeat("y\n", 200)))} {
		var out, end bytes.Buffer
		d := &demo{out: &out, end: &end, in: in, check: findCheck()}
		if err := d.run("dashboard", "--json"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if !json.Valid(end.Bytes()) {
			t.Errorf("%s: the dashboard: %.300s", name, end.String())
		}
		for _, private := range []string{home, "/" + who.Username + "/", "user:" + who.Username} {
			if private != "/" && strings.Contains(out.String()+end.String(), private) {
				t.Errorf("%s: %q is shown", name, private)
			}
		}
		if _, err := os.Stat(d.root); !os.IsNotExist(err) {
			t.Error("the made-up computer is still there", err)
		}
	}
}
