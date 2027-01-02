package cli

import (
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/alvinneal/Thrianta/internal/dialog"
	"github.com/alvinneal/Thrianta/internal/platform"
	"github.com/alvinneal/Thrianta/internal/sbom"
)

// pageServer is one MCP server, what it consists of, and whether that is approved.
type pageServer struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	Agents    []string      `json:"agents"`
	State     string        `json:"state"`     // approved, new, changed or malware
	Guarded   bool          `json:"guarded"`   // thrianta-guard starts it, and compares it each time
	Approved  int64         `json:"approved"`  // when, or 0
	Main      string        `json:"main"`      // the package it starts from
	Extension bool          `json:"extension"` // that is an editor extension, which starts it in its own way
	Remote    bool          `json:"remote"`    // it runs on another computer
	Unknown   string        `json:"unknown"`   // why its packages are not known
	Malware   []string      `json:"malware"`
	Changes   []string      `json:"changes"` // since the approval
	Notes     []string      `json:"notes"`
	Packages  []pagePackage `json:"packages"`
}

type pagePackage struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Type    string   `json:"type"`
	Bad     bool     `json:"bad"`     // known malware
	Scripts []string `json:"scripts"` // run when it is installed, or at each start
	Planned bool     `json:"planned"` // the next start downloads it
}

type pageServers struct {
	Guard   string       `json:"guard"`   // the program thrianta-guard
	Checked int64        `json:"checked"` // how new the list of known malware is. 0: not all of it was checked
	Servers []pageServer `json:"servers"`
}

// servers reads the files of all servers, so it is only asked when the page is
// open. It starts nothing, uses no network, and cannot approve anything.
func (a *App) servers() (*pageServers, error) {
	list, err := a.inventoryServers()
	if err != nil {
		return nil, err
	}
	return a.serversOf(list)
}

func (a *App) serversOf(list []sbom.Server) (*pageServers, error) {
	p := &pageServers{Guard: "thrianta-guard", Servers: []pageServer{}}
	if exe, err := os.Executable(); err == nil {
		if g := filepath.Join(filepath.Dir(exe), "thrianta-guard"); fileExists(g) {
			p.Guard = g
		}
	}
	env := sbom.NewEnv(a.home(), func(k string) string { return a.Env[k] })
	// An app that is started from the Dock has a shorter PATH than the agents.
	env.Path = strings.Join(append([]string{env.Path}, platform.KnownBinDirs(a.resolver())...), ":")
	rep := sbom.Scan(sbom.Host(), env, list)
	checked, err := a.knownMalware(rep)
	if err != nil {
		return nil, err
	}
	p.Checked = checked
	approvals, err := dialog.Read(dialog.Path(env.Config, env.Home))
	if err != nil {
		return nil, err
	}
	bad := map[string]bool{}
	for _, v := range rep.Vulnerabilities {
		for _, d := range v.Packages {
			bad[d] = bad[d] || v.Malicious
		}
	}
	for i, s := range approvals.Compare(rep) { // one for each result, in the same order
		r := rep.Results[i]
		x := pageServer{ID: s.Key, Name: s.Name, Agents: s.Agents, State: s.State, Extension: r.Server.Extension != "", Remote: r.Server.URL != "", Malware: s.Malware, Changes: s.Changes, Notes: append(s.Findings, s.Unsure...)}
		if !r.Resolved {
			x.Unknown = r.Reason
		}
		if len(r.Roots) > 0 {
			x.Main = rep.Packages[r.Roots[0]].Label()
		}
		if old := approvals.Items[s.Key]; old != nil {
			x.Approved = old.Approved.Unix()
		}
		if name := guardedName(r.Server); name != "" {
			// It has an approval of its own, and the guard compares with that at each
			// start. Here, secrets in its command are hidden, so this cannot.
			x.Guarded, x.State, x.Approved, x.Changes = true, "new", 0, nil
			if old := approvals.Items["server:launch/"+name]; old != nil {
				x.State, x.Approved = "approved", old.Approved.Unix()
			}
		}
		if len(s.Malware) > 0 {
			x.State = "malware"
		}
		for _, l := range []struct {
			keys    []string
			from    map[string]*sbom.Package
			planned bool
		}{{r.Packages, rep.Packages, false}, {r.Planned, rep.Planned, true}} {
			for _, d := range l.keys {
				k := l.from[d]
				x.Packages = append(x.Packages, pagePackage{Name: k.Name, Version: k.Version, Type: k.Type, Bad: bad[d], Planned: l.planned, Scripts: append(slices.Clone(k.InstallScripts), k.StartupFiles...)})
			}
		}
		p.Servers = append(p.Servers, x)
	}
	return p, nil
}

// guardedName gives the name after "thrianta-guard run", or nothing.
func guardedName(v sbom.Server) string {
	if path.Base(v.Command) == "thrianta-guard" && len(v.Args) > 2 && v.Args[0] == "run" && v.Args[2] == "--" {
		return v.Args[1]
	}
	return ""
}

func fileExists(name string) bool {
	st, err := os.Stat(name)
	return err == nil && st.Mode().IsRegular()
}

// knownMalware looks the packages up in the lists that "thrianta-guard update"
// gets, and says when the older one is from.
// ponytail: it reads the lists each time; keep them if opening the page gets slow.
func (a *App) knownMalware(rep *sbom.Report) (int64, error) {
	state := a.Env["XDG_STATE_HOME"]
	if state == "" {
		state = filepath.Join(a.home(), ".local", "state")
	}
	var open []*os.File
	defer func() {
		for _, f := range open {
			f.Close()
		}
	}()
	var oldest time.Time
	missing := false
	err := rep.CheckVulnerabilities(func(name string) (io.ReaderAt, int64, error) {
		f, err := os.Open(filepath.Join(state, "thrianta", "guard", "malware", name))
		if err != nil {
			missing = true
			return nil, 0, err
		}
		open = append(open, f)
		st, err := f.Stat()
		if err != nil {
			return nil, 0, err
		}
		if oldest.IsZero() || st.ModTime().Before(oldest) {
			oldest = st.ModTime()
		}
		return f, st.Size(), nil
	})
	if err != nil {
		return 0, errors.New("the list of known malware cannot be read (" + err.Error() + "). To replace it: thrianta-guard update --all")
	}
	if missing || oldest.IsZero() {
		return 0, nil
	}
	return oldest.Unix(), nil
}
