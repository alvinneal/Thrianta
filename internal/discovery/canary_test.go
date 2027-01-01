package discovery

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alvinneal/Thrianta/internal/testfixture"
)

// TestCanaryFilesAreActuallyRead proves the canary test is not vacuous:
// every fixture file that holds a planted secret must have been read by a
// scanner (it appears as evidence), and the secret must still not leak.
func TestCanaryFilesAreActuallyRead(t *testing.T) {
	for _, osName := range []string{"linux", "darwin", "windows"} {
		t.Run(osName, func(t *testing.T) {
			in, _ := fixtureInput(t, osName)
			fx := testfixture.Load(t, osName)
			// manual entries in the linux fixture point at acme's config
			if osName == "linux" {
				in.Manual = acmeManual()
			}
			res, err := Run(context.Background(), in, DefaultScanners())
			if err != nil {
				t.Fatal(err)
			}
			out, _ := json.Marshal(res)
			assertNoCanary(t, osName+" full result", string(out))
			refs := map[string]bool{}
			for _, e := range res.Entities {
				for _, ev := range e.Evidence {
					refs[ev.Ref.File] = true
				}
			}
			root := filepath.Join(fx.Dir, "root")
			planted := 0
			filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
				if err != nil || info.IsDir() {
					return nil
				}
				b, _ := os.ReadFile(p)
				if !strings.Contains(string(b), testfixture.Canary) {
					return nil
				}
				planted++
				rel, _ := filepath.Rel(root, p)
				logical := "/" + filepath.ToSlash(rel)
				if osName == "windows" {
					logical = "C:" + strings.TrimPrefix(logical, "/C")
				}
				if !refs[logical] {
					t.Errorf("fixture file with a planted secret was never read: %s", logical)
				}
				return nil
			})
			if planted == 0 {
				t.Fatal("no planted canaries found")
			}
			// the environment and process table also carry canaries
			envHas, procHas := false, false
			for _, v := range fx.Env {
				envHas = envHas || strings.Contains(v, testfixture.Canary)
			}
			pj, _ := json.Marshal(fx.Processes)
			procHas = strings.Contains(string(pj), testfixture.Canary)
			if !envHas || !procHas {
				t.Errorf("%s fixture should plant canaries in env (%v) and process args (%v)", osName, envHas, procHas)
			}
		})
	}
}
