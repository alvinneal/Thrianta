package discovery

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/fsview"
	"github.com/alvinneal/Thrianta/internal/platform"
)

// TestRealUnreadableDirectory uses real permission bits (not the simulated
// ones) to make sure an unreadable config dir yields coverage, not a crash.
func TestRealUnreadableDirectory(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions and a non-root user")
	}
	root := t.TempDir()
	home := filepath.Join(root, "home", "bob")
	gem := filepath.Join(home, ".gemini")
	os.MkdirAll(gem, 0o755)
	os.WriteFile(filepath.Join(gem, "settings.json"), []byte(`{"mcpServers":{"x":{"command":"y"}}}`), 0o644)
	ext := filepath.Join(home, ".vscode", "extensions")
	os.MkdirAll(ext, 0o755)
	os.Chmod(gem, 0o000)
	os.Chmod(ext, 0o000)
	t.Cleanup(func() { os.Chmod(gem, 0o755); os.Chmod(ext, 0o755) })

	in, _ := fixtureInput(t, "linux")
	in.FS = &fsview.Rooted{Root: root}
	in.Env = map[string]string{"HOME": "/home/bob", "PATH": "/usr/bin"}
	in.Paths = platform.NewResolver("linux", in.Env)
	in.Procs = platform.StaticProcessLister{}
	res, err := Run(t.Context(), in, DefaultScanners())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]contracts.CoverageEntry{}
	for _, c := range res.Coverage {
		got[c.Scope] = c
	}
	if c := got["agent:gemini-cli"]; c.Status != contracts.CoveragePartial {
		t.Errorf("gemini: %+v", c)
	}
	if c := got["extensions:/home/bob/.vscode/extensions"]; c.Status != contracts.CoveragePartial {
		t.Errorf("extensions: %+v", c)
	}
}
