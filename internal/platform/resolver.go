// Package platform holds the per-OS adapters behind interfaces.
//
// The layout logic (where config, data and extension directories live on
// each OS) is pure and keyed by a target GOOS, so fixture tests can exercise
// Linux, macOS and Windows layouts on any host. Host wiring lives in the
// build-tagged files host_<os>.go.
package platform

import (
	"regexp"
	"strings"

	"github.com/alvinneal/Thrianta/internal/fsview"
)

const (
	Linux   = "linux"
	Darwin  = "darwin"
	Windows = "windows"
)

// PathResolver resolves per-OS config and data locations from an
// environment map (never from the live process environment directly).
type PathResolver interface {
	OS() string
	Home() string
	// ConfigDir is the user config root: $XDG_CONFIG_HOME or ~/.config,
	// ~/Library/Application Support, %APPDATA%.
	ConfigDir() string
	// DataDir is the user data root: $XDG_DATA_HOME or ~/.local/share,
	// ~/Library/Application Support, %LOCALAPPDATA%.
	DataDir() string
	// Getenv looks a variable up (case-insensitively on Windows).
	Getenv(name string) string
	// Expand expands ~, ${VAR}, ${VAR:-default} and %VAR% in a path
	// template. ok is false if a referenced variable is unset and has no
	// default, in which case the path does not apply.
	Expand(template string) (p string, ok bool)
	// PathList returns the entries of the PATH variable.
	PathList() []string
	// ExecutableSuffixes are tried when looking a command up (PATHEXT).
	ExecutableSuffixes() []string
	// ThriantaDataDir is where Thrianta keeps its database and audit log.
	ThriantaDataDir() string
}

type resolver struct {
	goos string
	env  map[string]string
}

// NewResolver builds a resolver for a target OS and environment.
func NewResolver(goos string, env map[string]string) PathResolver {
	e := make(map[string]string, len(env))
	for k, v := range env {
		if goos == Windows {
			k = strings.ToUpper(k)
		}
		e[k] = v
	}
	return &resolver{goos: goos, env: e}
}

func (r *resolver) OS() string { return r.goos }

func (r *resolver) Getenv(name string) string {
	if r.goos == Windows {
		name = strings.ToUpper(name)
	}
	return r.env[name]
}

func (r *resolver) Home() string {
	if r.goos == Windows {
		if h := r.Getenv("USERPROFILE"); h != "" {
			return fsview.Clean(h)
		}
		if d, p := r.Getenv("HOMEDRIVE"), r.Getenv("HOMEPATH"); d != "" && p != "" {
			return fsview.Clean(d + p)
		}
		return ""
	}
	return fsview.Clean(r.Getenv("HOME"))
}

func (r *resolver) ConfigDir() string {
	switch r.goos {
	case Windows:
		if a := r.Getenv("APPDATA"); a != "" {
			return fsview.Clean(a)
		}
		return fsview.Join(r.Home(), "AppData/Roaming")
	case Darwin:
		return fsview.Join(r.Home(), "Library/Application Support")
	default:
		if x := r.Getenv("XDG_CONFIG_HOME"); fsview.IsAbs(x) {
			return fsview.Clean(x)
		}
		return fsview.Join(r.Home(), ".config")
	}
}

func (r *resolver) DataDir() string {
	switch r.goos {
	case Windows:
		if a := r.Getenv("LOCALAPPDATA"); a != "" {
			return fsview.Clean(a)
		}
		return fsview.Join(r.Home(), "AppData/Local")
	case Darwin:
		return fsview.Join(r.Home(), "Library/Application Support")
	default:
		if x := r.Getenv("XDG_DATA_HOME"); fsview.IsAbs(x) {
			return fsview.Clean(x)
		}
		return fsview.Join(r.Home(), ".local/share")
	}
}

func (r *resolver) ThriantaDataDir() string {
	if d := r.Getenv("THRIANTA_HOME"); d != "" {
		return fsview.Clean(d)
	}
	if r.goos == Darwin || r.goos == Windows {
		return fsview.Join(r.DataDir(), "Thrianta")
	}
	return fsview.Join(r.DataDir(), "thrianta")
}

var (
	braceVarRE   = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(:-([^}]*))?\}`)
	percentVarRE = regexp.MustCompile(`%([A-Za-z_][A-Za-z0-9_()]*)%`)
)

func (r *resolver) Expand(t string) (string, bool) {
	ok := true
	lookup := func(name, def string, hasDef bool) string {
		v := r.Getenv(name)
		if v == "" {
			// well-known derived variables
			switch strings.ToUpper(name) {
			case "XDG_CONFIG_HOME":
				if r.goos != Windows {
					v = fsview.Join(r.Home(), ".config")
				}
			case "XDG_DATA_HOME":
				if r.goos != Windows {
					v = fsview.Join(r.Home(), ".local/share")
				}
			case "APPDATA", "LOCALAPPDATA":
				if r.goos == Windows {
					if strings.ToUpper(name) == "APPDATA" {
						v = r.ConfigDir()
					} else {
						v = r.DataDir()
					}
				}
			case "USERPROFILE", "HOME":
				v = r.Home()
			}
		}
		if v == "" {
			if hasDef {
				return r.expandTilde(def)
			}
			ok = false
		}
		return v
	}
	s := braceVarRE.ReplaceAllStringFunc(t, func(m string) string {
		sm := braceVarRE.FindStringSubmatch(m)
		return lookup(sm[1], sm[3], sm[2] != "")
	})
	s = percentVarRE.ReplaceAllStringFunc(s, func(m string) string {
		return lookup(strings.Trim(m, "%"), "", false)
	})
	s = r.expandTilde(s)
	if !ok || s == "" {
		return "", false
	}
	s = fsview.Clean(s)
	if !fsview.IsAbs(s) {
		return "", false
	}
	return s, true
}

func (r *resolver) expandTilde(s string) string {
	if s == "~" {
		return r.Home()
	}
	if strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) {
		h := r.Home()
		if h == "" {
			return ""
		}
		return h + "/" + s[2:]
	}
	return s
}

func (r *resolver) PathList() []string {
	sep := ":"
	if r.goos == Windows {
		sep = ";"
	}
	var out []string
	seen := map[string]bool{}
	for _, p := range strings.Split(r.Getenv("PATH"), sep) {
		p = strings.Trim(strings.TrimSpace(p), `"`)
		if p == "" || !fsview.IsAbs(p) {
			continue // relative PATH entries depend on cwd; skip for reproducibility
		}
		p = fsview.Clean(p)
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func (r *resolver) ExecutableSuffixes() []string {
	if r.goos != Windows {
		return []string{""}
	}
	ext := r.Getenv("PATHEXT")
	if ext == "" {
		ext = ".COM;.EXE;.BAT;.CMD"
	}
	var out []string
	for _, e := range strings.Split(ext, ";") {
		if e = strings.ToLower(strings.TrimSpace(e)); e != "" {
			out = append(out, e)
		}
	}
	return out
}
