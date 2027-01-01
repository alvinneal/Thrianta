package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"go.yaml.in/yaml/v3"

	"github.com/alvinneal/Thrianta/internal/discovery"
)

// packageLists reads the packages that a file of a project names, by the name of
// the file. Only those from a registry: what is local code, or comes from git or
// an address, can have the name of malware by chance.
var packageLists = map[string]func([]byte) ([]string, error){
	"package-lock.json":   npmLock,
	"npm-shrinkwrap.json": npmLock,
	"package.json":        npmDirect,
	"yarn.lock":           yarnLock,
	"pnpm-lock.yaml":      pnpmLock,
	"bun.lock":            bunLock,
	"uv.lock":             pythonLock,
	"poetry.lock":         pythonLock,
	"pyproject.toml":      pythonDirect,
}

var (
	errJSON  = errors.New("it is no valid JSON")
	startsID = regexp.MustCompile(`^v?[0-9]`)
	pnpm5    = regexp.MustCompile(`^(.+)/([0-9]+\.[0-9]+\.[^_/]*)(?:_.*)?$`) // name/1.0.0_peer@2.0.0
)

// locked adds a package with its version, if that is one and no address.
func locked(l []string, name, between, version string) []string {
	if name == "" || !startsID.MatchString(version) {
		return l
	}
	return append(l, name+between+version)
}

// nameAndVersion splits "@scope/name@1.0.0".
func nameAndVersion(s string) (name, version string) {
	if i := strings.Index(s[min(1, len(s)):], "@"); i >= 0 {
		return s[:i+1], s[i+2:]
	}
	return s, ""
}

func npmLock(b []byte) (l []string, err error) {
	type old struct {
		Version string                     `json:"version"`
		Inside  map[string]json.RawMessage `json:"dependencies"`
	}
	var v struct {
		Packages map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		old // of npm 6 and before
	}
	if json.Unmarshal(b, &v) != nil {
		return nil, errJSON
	}
	for dir, p := range v.Packages {
		i := strings.LastIndex(dir, "node_modules/")
		if i < 0 || p.Link {
			continue
		}
		if p.Name == "" {
			p.Name = dir[i+len("node_modules/"):]
		}
		l = locked(l, p.Name, "@", p.Version)
	}
	if len(v.Packages) > 0 {
		return l, nil
	}
	var walk func(map[string]json.RawMessage) error
	walk = func(m map[string]json.RawMessage) error {
		for name, raw := range m {
			var p old
			if json.Unmarshal(raw, &p) != nil {
				return errJSON
			}
			if real, ok := strings.CutPrefix(p.Version, "npm:"); ok {
				name, p.Version = nameAndVersion(real)
			}
			l = locked(l, name, "@", p.Version)
			if err := walk(p.Inside); err != nil {
				return err
			}
		}
		return nil
	}
	return l, walk(v.Inside)
}

func npmDirect(b []byte) (l []string, err error) {
	var v struct {
		Normal map[string]any `json:"dependencies"`
		Dev    map[string]any `json:"devDependencies"`
		Maybe  map[string]any `json:"optionalDependencies"`
	}
	if json.Unmarshal(b, &v) != nil {
		return nil, errJSON
	}
	for _, m := range []map[string]any{v.Normal, v.Dev, v.Maybe} {
		for name, version := range m {
			if s, ok := version.(string); ok {
				l = append(l, name+"@"+s)
			}
		}
	}
	return l, nil
}

func yarnLock(b []byte) (l []string, err error) {
	if bytes.Contains(b, []byte("__metadata:")) { // yarn 2 and later
		var m map[string]struct {
			Resolution string `yaml:"resolution"`
		}
		if yaml.Unmarshal(b, &m) != nil {
			return nil, errors.New("it is no valid YAML")
		}
		for _, p := range m {
			if name, version, ok := strings.Cut(p.Resolution, "@npm:"); ok {
				version, _, _ = strings.Cut(version, "::")
				l = locked(l, name, "@", version)
			}
		}
		return l, nil
	}
	// "@a/b@^1.0.0", "@a/b@^1.1.0":
	//   version "1.1.2"
	name := ""
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		if line != "" && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "#") {
			spec, _, _ := strings.Cut(strings.TrimSuffix(line, ":"), ", ")
			spec = strings.Trim(spec, `"`)
			if _, real, ok := strings.Cut(spec, "@npm:"); ok {
				spec = real
			}
			wanted := ""
			if name, wanted = nameAndVersion(spec); strings.ContainsAny(wanted, ":/") {
				name = ""
			}
		} else if version, ok := strings.CutPrefix(line, "  version "); ok {
			l = locked(l, name, "@", strings.Trim(version, `"`))
		}
	}
	return l, nil
}

func pnpmLock(b []byte) (l []string, err error) {
	d := yaml.NewDecoder(bytes.NewReader(b))
	for { // pnpm itself can be in a document of its own
		var v struct {
			Packages map[string]yaml.Node `yaml:"packages"`
		}
		if err := d.Decode(&v); err == io.EOF {
			return l, nil
		} else if err != nil {
			return nil, errors.New("it is no valid YAML")
		}
		for k := range v.Packages {
			k, _, _ = strings.Cut(strings.TrimPrefix(k, "/"), "(")
			name, version := nameAndVersion(k)
			if m := pnpm5.FindStringSubmatch(k); m != nil {
				name, version = m[1], m[2]
			}
			l = locked(l, name, "@", version)
		}
	}
}

func bunLock(b []byte) (l []string, err error) {
	var v struct {
		Packages map[string][]any `json:"packages"`
	}
	if json.Unmarshal(discovery.StripJSONC(b), &v) != nil {
		return nil, errJSON
	}
	for _, p := range v.Packages {
		if len(p) > 0 {
			if s, ok := p[0].(string); ok {
				name, version := nameAndVersion(s)
				l = locked(l, name, "@", version)
			}
		}
	}
	return l, nil
}

// pythonLock is for uv and poetry.
func pythonLock(b []byte) (l []string, err error) {
	var v struct {
		Package []struct {
			Name    string         `toml:"name"`
			Version string         `toml:"version"`
			Source  map[string]any `toml:"source"`
		} `toml:"package"`
	}
	if toml.Unmarshal(b, &v) != nil {
		return nil, errors.New("it is no valid TOML")
	}
	for _, p := range v.Package {
		// uv always names the source, and poetry only one that is not PyPI.
		if kind, _ := p.Source["type"].(string); p.Source == nil || p.Source["registry"] != nil || kind == "legacy" {
			l = locked(l, p.Name, "==", p.Version)
		}
	}
	return l, nil
}

func pythonDirect(b []byte) ([]string, error) {
	var v struct {
		Project struct {
			Dependencies []string            `toml:"dependencies"`
			Optional     map[string][]string `toml:"optional-dependencies"`
		} `toml:"project"`
		Groups map[string][]any `toml:"dependency-groups"`
		Tool   struct {
			Poetry struct {
				Dependencies map[string]any `toml:"dependencies"`
			} `toml:"poetry"`
		} `toml:"tool"`
	}
	if toml.Unmarshal(b, &v) != nil {
		return nil, errors.New("it is no valid TOML")
	}
	l := v.Project.Dependencies
	for _, x := range v.Project.Optional {
		l = append(l, x...)
	}
	for _, g := range v.Groups {
		for _, x := range g {
			if s, ok := x.(string); ok {
				l = append(l, s)
			}
		}
	}
	for name, x := range v.Tool.Poetry.Dependencies {
		if _, ok := x.(string); ok && name != "python" {
			l = append(l, name)
		}
	}
	for i := range l {
		l[i], _, _ = strings.Cut(l[i], ";")
		l[i] = strings.TrimSpace(l[i])
	}
	return l, nil
}
