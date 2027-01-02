// Package sbom looks packages up: in lists of known malware and weaknesses, and
// among well-known names. So far it knows only packages that are not downloaded
// yet; what is installed comes with the supply-chain part.
package sbom

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Package is one package.
type Package struct {
	Type    string // npm, pypi, deb or apk
	Name    string
	Version string
	Dir     string // where it is, or a name for one that is not downloaded
	// Local is set for code that is not an installed package, such as the
	// user's own project. Its name says nothing about the public package of
	// that name.
	Local bool

	distro  string
	release string // of the Linux distribution
	// Security databases know the source package a system package is built from.
	source, sourceVersion string
}

// Result is what was found for one server.
type Result struct {
	Resolved bool
	Planned  []string // keys in Report.Planned: what its next start downloads
}

// Report has the packages to look up, and what was found.
type Report struct {
	Results  []Result
	Packages map[string]*Package // by Dir
	// Packages that are not on this machine. The version is empty if it is
	// not pinned.
	Planned map[string]*Package
	// Set by CheckVulnerabilities.
	Vulnerabilities []Vulnerability
	Checked         *Checked
}

// Label is "name@version" for display.
func (p *Package) Label() string {
	n := p.Name
	if n == "" {
		n = path.Base(p.Dir)
	}
	if p.Version != "" {
		n += "@" + p.Version
	}
	return n
}

var (
	packageNameRE  = regexp.MustCompile(`^(@[A-Za-z0-9_~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9_~-][A-Za-z0-9._~-]*$`)
	exactVersionRE = regexp.MustCompile(`^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?$`)
	pyNameRE       = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	pySepRE        = regexp.MustCompile(`[-_.]+`)
	pyReqRE        = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$`)
	pyVersionRE    = regexp.MustCompile(`^[0-9][0-9A-Za-z.!+_-]*$`)
)

// Wanted describes packages that a command would download. One that is not
// given by name, such as an address, has no Name: it can hold a password.
func Wanted(typ string, specs []string) []*Package {
	var out []*Package
	for _, spec := range specs {
		p := &Package{Type: typ}
		if typ == "pypi" {
			name, version, exact := pyRequirement(spec)
			if pyNameRE.MatchString(name) {
				p.Name = name
				if exact {
					p.Version = version
				}
			}
		} else {
			// "any-name@npm:real-name@1.0.0" installs real-name.
			if i := strings.Index(spec, "@npm:"); i > 0 {
				spec = spec[i+len("@npm:"):]
			}
			name, version := spec, ""
			if i := strings.LastIndex(spec, "@"); i > 0 {
				name, version = spec[:i], spec[i+1:]
			}
			if packageNameRE.MatchString(name) {
				p.Name = name
				if exactVersionRE.MatchString(version) {
					p.Version = strings.TrimPrefix(version, "v")
				}
			}
		}
		p.Dir = "not downloaded: " + typ + " " + p.Name + "@" + p.Version
		out = append(out, p)
	}
	return out
}

func normPy(s string) string { return pySepRE.ReplaceAllString(strings.ToLower(s), "-") }

func pyRequirement(spec string) (name, version string, exact bool) {
	m := pyReqRE.FindStringSubmatch(spec)
	if m == nil || strings.Contains(spec, "://") || strings.Contains(spec, "/") {
		return "", "", false
	}
	v := strings.TrimSpace(m[3])
	for _, op := range []string{"===", "==", "@"} {
		if x, ok := strings.CutPrefix(v, op); ok {
			x = strings.TrimSpace(x)
			return m[1], x, pyVersionRE.MatchString(x)
		}
	}
	return m[1], v, false
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func count(n int, what string) string {
	if n != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}

func uniq(in []string) []string {
	m := map[string]bool{}
	for _, s := range in {
		m[s] = true
	}
	return sortedKeys(m)
}
