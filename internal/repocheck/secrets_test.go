package repocheck

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/alvinneal/Thrianta/internal/testfixture"
)

// Real credential shapes. Fixture secrets use the tcanary_ prefix, and test
// tokens are assembled at runtime, so any match here is a real leak or a
// literal that secret scanners (and GitHub push protection) would flag.
var secretShapes = []struct {
	name string
	re   *regexp.Regexp
}{
	{"github token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}`)},
	{"github fine-grained token", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{40,}`)},
	{"anthropic key", regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{20,}`)},
	{"openai key", regexp.MustCompile(`\bsk-(proj-|svcacct-)?[A-Za-z0-9_\-]{32,}`)},
	{"aws access key", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"slack token", regexp.MustCompile(`\bxox[abpors]-[0-9]{6,}-[0-9A-Za-z\-]{10,}`)},
	{"google api key", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`)},
	{"gitlab token", regexp.MustCompile(`\bglpat-[0-9A-Za-z_\-]{20,}`)},
	{"npm token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
	{"stripe key", regexp.MustCompile(`\b[sr]k_live_[0-9A-Za-z]{20,}`)},
	{"private key", regexp.MustCompile(`-----BEGIN ([A-Z]+ )?PRIVATE KEY-----`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}`)},
}

// Files that must never be in the tree, whatever their content.
var forbiddenName = regexp.MustCompile(`(?i)(^|/)(\.env(\..*)?|.*\.pem|.*\.p12|.*\.pfx|id_(rsa|ed25519|ecdsa)(\.pub)?|\.netrc|\.npmrc|\.pypirc|thrianta\.db.*|audit\.jsonl|.*\.sqlite3?|settings\.local\.json)$`)

// walk visits every non-ignored candidate file under the repo root,
// tracked or not, so a secret is caught before it is committed.
func walk(t *testing.T, fn func(rel string, data []byte)) {
	root := testfixture.RepoRoot(t)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(strings.TrimPrefix(p, root+string(filepath.Separator)))
		if d.IsDir() {
			switch rel {
			case ".git", "dist", ".idea", ".vscode", "web/node_modules", "web/app/dist", "web/src-tauri/target", "web/src-tauri/gen":
				return filepath.SkipDir
			}
			return nil
		}
		if rel == ".git" || rel == "thrianta" || rel == "thrianta.exe" || strings.HasSuffix(rel, ".test") {
			return nil // a file in a second working copy, or gitignored build output
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		fn(rel, data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestNoSecretsInRepo(t *testing.T) {
	n := 0
	walk(t, func(rel string, data []byte) {
		n++
		// Claude Code writes this one by itself; git says whether it could be committed.
		if rel == ".claude/settings.local.json" && exec.Command("git", "-C", testfixture.RepoRoot(t), "check-ignore", "-q", rel).Run() == nil {
			return
		}
		if forbiddenName.MatchString(rel) {
			t.Errorf("%s: this kind of file must not be in the repository", rel)
		}
		if bytes.IndexByte(data, 0) >= 0 {
			return // binary
		}
		for i, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, testfixture.Canary) {
				continue // planted fake secret
			}
			for _, s := range secretShapes {
				if m := s.re.FindString(line); m != "" {
					// never print the match itself
					t.Errorf("%s:%d: looks like a real %s (%d chars); use a tcanary_ fixture value or build test tokens at runtime", rel, i+1, s.name, len(m))
				}
			}
		}
	})
	if n < 50 {
		t.Fatalf("only %d files scanned; walker is broken", n)
	}
}

// TestNoDeveloperPaths keeps the scanning developer's home directory and
// username out of committed files (fixtures use /home/alice).
func TestNoDeveloperPaths(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || len(home) < 7 {
		t.Skip("no usable home directory")
	}
	home = filepath.ToSlash(home)
	if strings.HasSuffix(home, "/alice") {
		t.Skip("home dir collides with fixture user")
	}
	needles := []string{home + "/", strings.ReplaceAll(home, "/", `\`) + `\`}
	walk(t, func(rel string, data []byte) {
		for _, nd := range needles {
			if bytes.Contains(data, []byte(nd)) {
				t.Errorf("%s: contains this machine's home directory path", rel)
			}
		}
	})
}

// TestShapesDetect proves the patterns fire on realistic values.
func TestShapesDetect(t *testing.T) {
	samples := []string{
		"gh" + "p_" + strings.Repeat("A1b2", 9),
		"sk-" + "ant-api03-" + strings.Repeat("x", 40),
		"AK" + "IA" + "ABCDEFGHIJKLMNOP",
		"-----BEGIN " + "OPENSSH PRIVATE KEY-----",
		"ey" + "J" + strings.Repeat("a", 12) + ".ey" + "J" + strings.Repeat("b", 12) + "." + strings.Repeat("c", 12),
	}
	for _, s := range samples {
		hit := false
		for _, sh := range secretShapes {
			hit = hit || sh.re.MatchString(s)
		}
		if !hit {
			t.Errorf("pattern set missed sample %d", len(s))
		}
	}
	for _, name := range []string{".env", "x/.env.local", "id_rsa", "deploy.pem", "thrianta.db-wal", "audit.jsonl"} {
		if !forbiddenName.MatchString(name) {
			t.Errorf("forbidden name %q not matched", name)
		}
	}
	for _, name := range []string{"testdata/home/linux/root/home/alice/.claude/.credentials.json", "env.go", "internal/redact/redact.go"} {
		if forbiddenName.MatchString(name) {
			t.Errorf("legit file %q matched", name)
		}
	}
}
