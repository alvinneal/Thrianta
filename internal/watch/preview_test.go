package watch

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestPreview(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the paths of the commands are those of a Unix shell")
	}
	defer func(old []string) { tempDirs = old }(tempDirs)
	tempDirs = []string{"/tmp-of-the-test/"}
	home, _ := filepath.EvalSymlinks(t.TempDir())
	write := func(f, text string, age time.Duration) {
		t.Helper()
		f = filepath.Join(home, f)
		os.MkdirAll(filepath.Dir(f), 0o700)
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		at := time.Date(2026, 5, 4, 3, 2, 1, 0, time.Local).Add(-age)
		os.Chtimes(f, at, at)
	}
	write("Documents/a/1", strings.Repeat("x", 1500), time.Hour)
	write("Documents/a/deep/\x1b[2Jnew", "x", 0)
	write("Documents/b/3", "x", time.Hour)
	write("Documents/two words/4", "x", time.Hour)
	write("outside", "x", 0)
	os.Symlink(filepath.Join(home, "outside"), filepath.Join(home, "Documents/a/link"))
	os.Symlink(filepath.Join(home, "Documents/b"), filepath.Join(home, "Documents/to-b"))
	os.Mkdir(filepath.Join(home, "Documents/empty"), 0o700)
	write("app/build/x", "x", 0)
	write("app/package.json", `{"name":"my-lib","version":"1.2.3"}`, 0)
	ask := func(c string) (text, short string) {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"command": c})
		l, _, _ := Ask(Call{Tool: "Bash", Input: b, Cwd: home + "/app", Home: home}, Memory{})
		if len(l) == 0 {
			t.Fatal("no question: ", c)
		}
		return l[0].Preview, l[0].Short
	}
	for c, want := range map[string]string{
		"rm -rf ~/Documents/b":                          "It would delete 1 file, 1 B. The newest is \"3\", changed 2026-05-04 02:02.",
		"rm -rf ~/Documents/b ~/Documents/b/3":          "It would delete 1 file, ",
		"rm -rf ~/Documents/b ~/Documents/b":            "It would delete 1 file, ",
		"rm -rf ~/Documents/b '" + "~/Documents/x'":     "It would delete at least 1 file, ",
		"rm -rf ~/Documents/b $X":                       "It would delete at least 1 file, ",
		"rm -rf ~/Documents/b; ls | xargs rm -rf":       "It would delete at least 1 file, ",
		"rm -rf ~/Documents/two\\ words":                "It would delete 1 file, ",
		"cd ~/Documents && rm -rf b":                    "It would delete 1 file, ",
		"rm -rf ~/Documents/empty":                      "It would delete 0 files, 0 B.",
		"rm -rf ~/Documents/to-b":                       "It would delete 1 file, ", // the link, not the folder
		"rm -rf ~/Documents/b ~/Documents/a/*":          "It would delete 4 files, ",
		"find ~/Documents/b -delete":                    "It would delete 1 file, ",
		"psql -c 'drop table x'; rm ~/Documents/a/1 -f": "It would delete 1 file, 1.5 KB.",
		"psql -c 'drop table x'; rm ~/Documents/a":      "",
		"rm -rf ~/Documents/gone":                       "",
		"rm -rf ~":                                      "",
		"rm -rf ~/*":                                    "",
		"npm publish":                                   "The package is \"my-lib\", version \"1.2.3\".",
		"sudo npm publish --dry-run":                    "",
		"rm -rf ~/Documents/b; sh -c \"echo '\"":        "It would delete at least 1 file, ",
		"cd ~ && npm publish":                           "",
		"sudo ls":                                       "",
		"sudo rm -rf build":                             "",
	} {
		got, short := ask(c)
		if !strings.HasPrefix(got, want) || want == "" && got != "" {
			t.Errorf("%s: want %q, got %q", c, want, got)
		}
		if strings.Contains(short, "newest") || (short == "") != !strings.Contains(got, "It would") {
			t.Errorf("%s: %q", c, short)
		}
	}
	if got, _ := ask("rm -rf ~/Documents/a"); !strings.HasPrefix(got, `It would delete 3 files, 1.`) || !strings.Contains(got, `newest is "`) || strings.Contains(got, "\x1b") {
		t.Errorf("%q", got)
	}

	defer func(old time.Duration) { previewTime = old }(previewTime)
	for i := range 3000 {
		write(fmt.Sprint("Documents/many/", i), "", 0)
	}
	for previewTime = 20 * time.Microsecond; previewTime < time.Minute; previewTime *= 2 {
		got, _ := ask("rm -rf ~/Documents/many")
		if strings.Contains(got, " 3,000 files") {
			break
		}
		if got != "" && !strings.Contains(got, "at least") {
			t.Fatalf("%q", got)
		}
	}
}

func TestNumbers(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 1234567: "1,234,567"} {
		if got := number(n); got != want {
			t.Error(got, want)
		}
	}
	for n, want := range map[int64]string{0: "0 B", 999: "999 B", 1500: "1.5 KB", 12_345_678: "12 MB", 3_200_000_000: "3.2 GB"} {
		if got := size(n); got != want {
			t.Error(got, want)
		}
	}
}

// A home folder can be anywhere.
func TestAskOtherHome(t *testing.T) {
	for home, n := range map[string]int{"/data/people/a": 1, "/home/a": 1, "/Users/a": 1, "/root": 1} {
		for _, c := range []string{"rm -rf ~", "rm -rf ~/*", "cd ~ && rm -rf ."} {
			b, _ := json.Marshal(map[string]string{"command": c})
			l, _, err := Ask(Call{Tool: "Bash", Input: b, Cwd: home + "/x/y", Home: home}, Memory{})
			if err != nil || len(l) != n || l[0].Level != High {
				t.Error(home, c, l, err)
			}
		}
	}
}
