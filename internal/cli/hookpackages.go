package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/alvinneal/Thrianta/internal/sbom"
	"github.com/alvinneal/Thrianta/internal/watch"
)

const (
	maxPackageList = 32 << 20
	oldList        = 7 * 24 * time.Hour
)

// getsPackages looks up what a command would download: known malware, which is
// refused, and names that imitate a well-known one. It uses only lists that are
// on this computer, so nobody learns what is installed. known is what the
// session checked before, and checked what it did now.
func (a *App) getsPackages(gets []watch.Get, known map[string]bool) (l []watch.Warning, malware string, checked map[string]bool, err error) {
	rep := &sbom.Report{Packages: map[string]*sbom.Package{}, Planned: map[string]*sbom.Package{}}
	from := map[string]string{} // where it is named, if that is not the command
	checked = map[string]bool{}
	var alike []string
	for _, g := range gets {
		for _, p := range sbom.Wanted(g.Type, g.Specs) {
			k := "gets " + p.Type + " " + p.Label()
			if p.Name == "" || known[k] || checked[k] { // an address has rules of its own
				continue
			}
			checked[k] = true
			rep.Planned[p.Dir] = p
			if like := sbom.Lookalike(p); like != "" {
				alike = append(alike, strconv.Quote(p.Name)+", which is not the well-known "+strconv.Quote(like))
			}
		}
		listed, e := listedPackages(g)
		err = errors.Join(err, e)
		for file, specs := range listed {
			for _, p := range sbom.Wanted(g.Type, specs) {
				if p.Name != "" && rep.Planned[p.Dir] == nil {
					rep.Planned[p.Dir], from[p.Dir] = p, file
				}
			}
		}
	}
	if len(alike) > 0 {
		what := alike[0]
		if len(alike) > 1 {
			what += fmt.Sprintf(" (and %d more like that)", len(alike)-1)
		}
		l = append(l, watch.Warning{Level: watch.High, Rule: "look-alike", What: "gets the package " + what, Why: "names like that are used to spread malware, so check how it is written"})
	}
	if len(rep.Planned) == 0 {
		return l, "", checked, err
	}
	newest, e := a.knownMalware(rep)
	if e != nil {
		return l, "", checked, errors.Join(err, e)
	}
	var bad, maybe []string
	for _, v := range rep.Vulnerabilities {
		for _, d := range v.Packages {
			p := rep.Planned[d]
			name := p.Label()
			if from[d] != "" {
				name += " in " + from[d]
			}
			switch {
			case v.Malicious:
				bad = append(bad, name+" (https://osv.dev/"+v.ID+")")
			// Some versions of well-known packages were malware for some hours, and
			// are gone from the registry. Asking each time would only tire people.
			case v.Possible && !sbom.WellKnown(p):
				maybe = append(maybe, name)
			}
		}
	}
	slices.Sort(bad)
	slices.Sort(maybe)
	if bad = slices.Compact(bad); len(bad) > 0 {
		malware = strings.Join(bad[:min(3, len(bad))], ", ")
		if len(bad) > 3 {
			malware += fmt.Sprintf(" and %d more", len(bad)-3)
		}
		return l, malware, checked, nil
	}
	if maybe = slices.Compact(maybe); len(maybe) > 0 {
		l = append(l, watch.Warning{Level: watch.High, Rule: "maybe-malware", What: "gets " + maybe[0] + ", of which some versions were malware", Why: "the command does not say exactly which version it gets"})
	}
	if note := "gets note"; !known[note] {
		switch {
		case newest == 0:
			checked[note] = true
			a.news = strings.TrimSpace(a.news + "\nThrianta has no list of known malware, so it only compared the names of these packages with well-known ones. To get the list: thrianta-guard update")
		case time.Since(time.Unix(newest, 0)) > oldList:
			checked[note] = true
			a.news = strings.TrimSpace(a.news + "\nThrianta's list of known malware is from " + time.Unix(newest, 0).Format(time.DateOnly) + ", so it does not know newer malware. To bring it up to date: thrianta-guard update")
		}
	}
	return l, "", checked, err
}

// listedPackages returns the packages that the files of a project name.
func listedPackages(g watch.Get) (map[string][]string, error) {
	out := map[string][]string{}
	if g.Dir != "" {
		// The lock file has all packages with their exact versions.
		for _, name := range []string{"package-lock.json", "npm-shrinkwrap.json", "package.json"} {
			b, err := readPackageList(path.Join(g.Dir, name))
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			var specs []string
			if err == nil {
				specs, err = npmListed(b, name == "package.json")
			}
			if err != nil {
				return out, fmt.Errorf("%s cannot be read (%w)", name, err)
			}
			if len(specs) > 0 {
				out[name] = specs
				break
			}
		}
	}
	seen := map[string]bool{}
	files := slices.Clone(g.Files)
	for i := 0; i < len(files) && i < 50; i++ {
		f := files[i]
		if seen[f] || strings.Contains(f, "://") {
			continue
		}
		seen[f] = true
		b, err := readPackageList(f)
		if errors.Is(err, fs.ErrNotExist) { // pip says so itself
			continue
		}
		if err != nil {
			return out, fmt.Errorf("a list of requirements cannot be read (%w)", err)
		}
		for _, line := range strings.Split(strings.ReplaceAll(string(b), "\\\n", " "), "\n") {
			line, _, _ = strings.Cut(" "+line, " #")
			line, _, _ = strings.Cut(line, ";") // only for some systems
			line, _, _ = strings.Cut(line, " --")
			line = strings.TrimSpace(line)
			if more, ok := strings.CutPrefix(line, "-r"); ok {
				if more = strings.TrimSpace(more); !path.IsAbs(more) {
					more = path.Join(path.Dir(f), more)
				}
				files = append(files, more)
			} else if line != "" && !strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "#") {
				out[path.Base(f)] = append(out[path.Base(f)], line)
			}
		}
	}
	return out, nil
}

func npmListed(b []byte, direct bool) (specs []string, err error) {
	var v struct {
		Packages map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Normal map[string]any `json:"dependencies"`
		Dev    map[string]any `json:"devDependencies"`
		Maybe  map[string]any `json:"optionalDependencies"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, errors.New("it is no valid JSON")
	}
	for dir, p := range v.Packages {
		i := strings.LastIndex(dir, "node_modules/")
		if i < 0 || p.Link {
			continue
		}
		if p.Name == "" {
			p.Name = dir[i+len("node_modules/"):]
		}
		specs = append(specs, p.Name+"@"+p.Version)
	}
	if direct {
		for _, l := range []map[string]any{v.Normal, v.Dev, v.Maybe} {
			for name, version := range l {
				if s, ok := version.(string); ok {
					specs = append(specs, name+"@"+s)
				}
			}
		}
	}
	return specs, nil
}

func readPackageList(file string) ([]byte, error) {
	st, err := os.Stat(file)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxPackageList {
		return nil, errors.New("it is too large, or no normal file")
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxPackageList))
}
