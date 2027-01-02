package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alvinneal/Thrianta/internal/watch"
)

func TestPackageLists(t *testing.T) {
	for _, c := range []struct{ name, file, text, want string }{
		{"npm", "package-lock.json", `{"packages":{"":{"name":"own","version":"1.0.0"},"node_modules/a":{"version":"1.0.0"},"node_modules/a/node_modules/@s/b":{"version":"2.0.0"},
			"node_modules/alias":{"name":"real","version":"3.0.0"},"node_modules/own2":{"link":true},"packages/own2":{"version":"1.0.0"}}}`, "@s/b@2.0.0 a@1.0.0 real@3.0.0"},
		{"npm 6", "package-lock.json", `{"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}},"alias":{"version":"npm:@s/real@3.0.0"},"g":{"version":"git+ssh://x/y"}}}`, "@s/real@3.0.0 a@1.0.0 b@2.0.0"},
		{"yarn 1", "yarn.lock", "# yarn lockfile v1\n\n\"@s/b@^1.0.0\", \"@s/b@^1.1.0\":\n  version \"1.1.2\"\n  dependencies:\n    version \"^9.0.0\"\n\na@1:\r\n  version \"1.0.0\"\r\n\n\"alias@npm:real@^3\":\n  version \"3.0.0\"\n\n\"g@git+https://x/y.git\":\n  version \"4.0.0\"\n", "@s/b@1.1.2 a@1.0.0 real@3.0.0"},
		{"yarn 4", "yarn.lock", "__metadata:\n  version: 8\n\n\"@s/b@npm:^1.0.0, @s/b@npm:^1.1.0\":\n  version: 1.1.2\n  resolution: \"@s/b@npm:1.1.2\"\n\n\"alias@npm:real@^3\":\n  version: 3.0.0\n  resolution: \"real@npm:3.0.0\"\n\n\"own@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"own@workspace:.\"\n\n\"p@patch:p@npm%3A1.0.0#./x\":\n  version: 1.0.0\n  resolution: \"p@patch:p@npm%3A1.0.0#./x\"\n", "@s/b@1.1.2 real@3.0.0"},
		{"pnpm 9", "pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  '@s/b@1.1.2':\n    resolution: {integrity: x}\n  a@1.0.0:\n    resolution: {integrity: x}\n  g@https://codeload.github.com/x/y/tar.gz/1:\n    resolution: {tarball: x}\nsnapshots:\n  a@1.0.0(c@2.0.0): {}\n", "@s/b@1.1.2 a@1.0.0"},
		{"pnpm with itself", "pnpm-lock.yaml", "packages:\n  pnpm@10.0.0: {}\n---\npackages:\n  a@1.0.0: {}\n", "a@1.0.0 pnpm@10.0.0"},
		{"pnpm 6", "pnpm-lock.yaml", "packages:\n  /@s/b@1.1.2(c@2.0.0):\n    dev: true\n  /a@1.0.0:\n    dev: true\n", "@s/b@1.1.2 a@1.0.0"},
		{"pnpm 5", "pnpm-lock.yaml", "packages:\n  /@s/b/1.1.2:\n    dev: true\n  /a/1.0.0_c@2.0.0:\n    dev: true\n  /d/1.0.0:\n    dev: true\n", "@s/b@1.1.2 a@1.0.0 d@1.0.0"},
		{"bun", "bun.lock", "{\n  \"lockfileVersion\": 1,\n  \"packages\": {\n    \"@s/b\": [\"@s/b@1.1.2\", \"\", {}, \"sha\"],\n    \"alias\": [\"real@3.0.0\", \"\", {}, \"sha\"],\n    \"own\": [\"own@workspace:packages/own\"],\n  },\n}\n", "@s/b@1.1.2 real@3.0.0"},
		{"uv", "uv.lock", "version = 1\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n[[package]]\nname = \"own\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n[[package]]\nname = \"g\"\nversion = \"0.1.0\"\nsource = { git = \"https://x/y\" }\n", "a==1.0.0"},
		{"poetry", "poetry.lock", "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n[[package]]\nname = \"g\"\nversion = \"0.1.0\"\n[package.source]\ntype = \"git\"\nurl = \"x\"\n[[package]]\nname = \"m\"\nversion = \"2.0.0\"\n[package.source]\ntype = \"legacy\"\nurl = \"x\"\n", "a==1.0.0 m==2.0.0"},
		{"pyproject", "pyproject.toml", "[project]\ndependencies = [\"a>=1; python_version<'3.9'\", \"b\"]\n[project.optional-dependencies]\nx = [\"c==2\"]\n[dependency-groups]\ndev = [\"d\", {include-group = \"y\"}]\n[tool.poetry.dependencies]\npython = \"^3.9\"\ne = \"^1\"\nown = {path = \"../own\"}\n", "a>=1 b c==2 d e"},
	} {
		got, err := packageLists[c.file]([]byte(c.text))
		slices.Sort(got)
		if s := strings.Join(got, " "); err != nil || s != c.want {
			t.Errorf("%s: %q, %v; want %q", c.name, s, err, c.want)
		}
	}
	for file, read := range packageLists {
		if _, err := read([]byte("{\"packages\": [\n")); err == nil && file != "yarn.lock" {
			t.Errorf("%s: what cannot be read is no error", file)
		}
	}
}

// The lock file of a workspace is above, but one outside of the repository is not meant.
func TestListedPackagesAbove(t *testing.T) {
	top := t.TempDir()
	repo, in := filepath.Join(top, "repo"), filepath.Join(top, "repo", "packages", "x")
	for _, d := range []string{in, filepath.Join(repo, ".git")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(file, text string) {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	g := watch.Get{Type: "npm", Dir: filepath.ToSlash(in), Locks: []string{"yarn.lock"}, Names: "package.json"}
	write(filepath.Join(top, "yarn.lock"), "outside@1:\n  version \"1.0.0\"\n")
	write(filepath.Join(in, "package.json"), `{"dependencies":{"named":"^1"}}`)
	if l, err := listedPackages(g); err != nil || strings.Join(l["package.json"], " ") != "named@^1" || len(l) != 1 {
		t.Errorf("without a lock file: %v, %v", l, err)
	}
	write(filepath.Join(repo, "yarn.lock"), "a@1:\n  version \"1.0.0\"\n")
	if l, err := listedPackages(g); err != nil || strings.Join(l["yarn.lock"], " ") != "a@1.0.0" || len(l) != 1 {
		t.Errorf("with one above: %v, %v", l, err)
	}
}

func FuzzPackageLists(f *testing.F) {
	f.Add([]byte("a@1:\n  version \"1.0.0\"\n"))
	f.Add([]byte("packages:\n  /a/1.0.0_c@2.0.0: {}\n"))
	f.Add([]byte(`{"packages":{"a":["@"]}}`))
	f.Fuzz(func(_ *testing.T, b []byte) {
		for _, read := range packageLists {
			read(b)
		}
	})
}
