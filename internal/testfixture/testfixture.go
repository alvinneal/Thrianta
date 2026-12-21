// Package testfixture loads the fixture home directories under
// testdata/home/<os> for tests. Each fixture has a root/ tree, viewed through
// fsview.Rooted, and a fixture.json with the environment, virtual symlinks,
// simulated unreadable paths and a process-table snapshot.
package testfixture

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/alvinneal/Thrianta/internal/fsview"
	"github.com/alvinneal/Thrianta/internal/platform"
)

// Canary is the prefix of every fake secret planted in fixtures.
const Canary = "tcanary_"

type Fixture struct {
	OS         string                   `json:"os"`
	Env        map[string]string        `json:"env"`
	Links      map[string]string        `json:"links"`
	Unreadable []string                 `json:"unreadable"`
	Processes  platform.ProcessSnapshot `json:"processes"`

	Dir string `json:"-"`
	FS  *fsview.Rooted
}

// RepoRoot finds the module root by walking up to go.mod.
func RepoRoot(t testing.TB) string {
	t.Helper()
	d, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			return d
		}
		p := filepath.Dir(d)
		if p == d {
			t.Fatal("go.mod not found")
		}
		d = p
	}
}

// Load loads testdata/home/<name>.
func Load(t testing.TB, name string) *Fixture {
	t.Helper()
	return LoadDir(t, filepath.Join(RepoRoot(t), "testdata", "home", name))
}

// LoadDir loads a fixture from an explicit directory (e.g. a mutated copy).
func LoadDir(t testing.TB, dir string) *Fixture {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f Fixture
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	f.Dir = dir
	un := map[string]bool{}
	for _, u := range f.Unreadable {
		un[fsview.Clean(u)] = true
	}
	links := map[string]string{}
	for k, v := range f.Links {
		links[fsview.Clean(k)] = v
	}
	f.FS = &fsview.Rooted{Root: filepath.Join(dir, "root"), Links: links, Unreadable: un}
	return &f
}

// Procs returns a static process lister for the fixture snapshot.
func (f *Fixture) Procs() platform.ProcessLister {
	return platform.StaticProcessLister{Snapshot: f.Processes}
}

// CopyTree copies a fixture dir so a test can mutate it.
func CopyTree(t testing.TB, src string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}
