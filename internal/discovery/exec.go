package discovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strings"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/discovery/registry"
	"github.com/alvinneal/Thrianta/internal/fsview"
	"github.com/alvinneal/Thrianta/internal/platform"
	"github.com/alvinneal/Thrianta/internal/runner"
)

const (
	scannerExec   = "executable"
	maxHashBytes  = 2 << 30
	maxVersionLen = 64
)

// ExecutableScanner finds agent binaries and related tools on PATH and in
// known bin dirs, hashes them and infers how they were installed.
type ExecutableScanner struct{}

func (ExecutableScanner) Name() string { return scannerExec }

type wanted struct {
	name      string
	category  string
	agentID   string // registry entry id
	agentTool bool   // agent without registry entry (aider, goose)
	probe     bool
}

func wantedBinaries(reg *registry.Registry) []wanted {
	var out []wanted
	seen := map[string]int{}
	add := func(w wanted) {
		k := strings.ToLower(w.name)
		if i, ok := seen[k]; ok {
			if out[i].agentID == "" {
				out[i].agentID = w.agentID
			}
			out[i].probe = out[i].probe || w.probe
			out[i].agentTool = out[i].agentTool || w.agentTool
			if out[i].category == "" {
				out[i].category = w.category
			}
			return
		}
		seen[k] = len(out)
		out = append(out, w)
	}
	for _, t := range reg.Tools {
		for _, n := range t.Names {
			add(wanted{name: n, category: t.Category, agentTool: t.Agent, probe: t.Probe})
		}
	}
	for _, e := range reg.Entries {
		for _, b := range e.Binaries {
			add(wanted{name: b, category: "agent", agentID: e.ID})
		}
	}
	return out
}

func (ExecutableScanner) Scan(ctx context.Context, in *Input, _ *Result) (*Result, error) {
	b := newBuilder()
	var dirs []string
	seenDir := map[string]bool{}
	inPath := map[string]bool{}
	for _, d := range in.Paths.PathList() {
		if !seenDir[d] {
			seenDir[d] = true
			inPath[d] = true
			dirs = append(dirs, d)
		}
	}
	for _, d := range platform.KnownBinDirs(in.Paths) {
		if !seenDir[d] {
			seenDir[d] = true
			dirs = append(dirs, d)
		}
	}
	var problems []string
	for _, d := range dirs {
		if _, err := in.FS.ReadDir(d); err != nil && errors.Is(err, fs.ErrPermission) {
			problems = append(problems, d+": permission denied")
		}
	}
	probeAllow := map[string]bool{}
	for _, n := range in.Registry.ProbeAllowlist() {
		probeAllow[strings.ToLower(n)] = true
	}
	seenResolved := map[string]bool{}
	var skipped []string // programs named like an agent that are not it
	for _, w := range wantedBinaries(in.Registry) {
		first := true
		for _, d := range dirs {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			for _, suf := range in.Paths.ExecutableSuffixes() {
				p := fsview.Join(d, w.name+suf)
				info, err := in.FS.Stat(p)
				if err != nil {
					if errors.Is(err, fs.ErrPermission) {
						problems = append(problems, p+": permission denied")
					}
					continue
				}
				if info.IsDir() || (in.RequireExecBit && in.OS != platform.Windows && info.Mode().Perm()&0o111 == 0) {
					continue
				}
				resolved, err := in.FS.EvalSymlinks(p)
				if err != nil {
					resolved = p
				}
				if seenResolved[resolved] {
					continue
				}
				seenResolved[resolved] = true
				where := "found in known bin dir"
				if inPath[d] {
					where = "found on PATH"
				}
				var verdict identVerdict
				if w.agentID != "" || w.agentTool {
					verdict = identify(in, w.name, p, resolved)
					switch verdict.state {
					case identOther, identUnconfirmed:
						skipped = append(skipped, p+": "+verdict.why)
						continue
					}
				}
				exe := executableEntity(in, w.name, w.category, p, resolved, where, &problems)
				if verdict.state == identShim {
					exe.Attributes.Category = "launcher"
					exe.Evidence = append(exe.Evidence, ev(scannerExec, verdict.why, contracts.BasisInferred, resolved, ""))
					b.entity(exe)
					continue
				}
				if verdict.state == identConfirmed {
					exe.Evidence = append(exe.Evidence, ev(scannerExec, "confirmed as "+w.name+": "+verdict.why, contracts.BasisObserved, resolved, ""))
				}
				if in.ProbeVersions && isXcodeStub(in, resolved) {
					exe.Evidence = append(exe.Evidence, ev(scannerExec, "version not asked: a placeholder for the Xcode command line tools, which are not installed", contracts.BasisInferred, p, ""))
				} else if in.ProbeVersions && probeAllow[strings.ToLower(w.name)] {
					probeVersion(ctx, in, &exe, p)
				}
				b.entity(exe)
				if first {
					linkAgentBinary(in, b, w, exe, verdict)
				}
				first = false
			}
		}
	}
	problems = append(problems, scanMacApps(in, b)...)
	// manual entries with a declared executable
	for _, m := range in.Manual {
		if m.Executable == "" {
			continue
		}
		p := fsview.Clean(m.Executable)
		if !fsview.IsAbs(p) {
			continue
		}
		info, err := in.FS.Stat(p)
		if err != nil || info.IsDir() {
			continue
		}
		resolved, err := in.FS.EvalSymlinks(p)
		if err != nil {
			resolved = p
		}
		exe := executableEntity(in, fsview.Base(p), "manual", p, resolved, "declared by manual entry and present", &problems)
		b.entity(exe)
		b.edge(exe.ID, contracts.RelLaunches, contracts.EntityID(m.Kind, m.IdentityKey), contracts.EdgeConfigured,
			ev(scannerExec, "manual entry declares this executable", contracts.BasisDeclared, p, ""))
	}
	if len(skipped) > 0 {
		b.cover(scannerExec, "agent-name-matches", contracts.CoveragePartial,
			"not listed, because they are not (or could not be confirmed as) the agent with that name: "+capList(skipped, 20)+
				". If one of them is an agent, register it with 'thrianta inventory add'")
	}
	if len(problems) > 0 {
		b.cover(scannerExec, "path", contracts.CoveragePartial, strings.Join(sortedUnique(problems), "; "))
	} else {
		b.cover(scannerExec, "path", contracts.CoverageComplete, fmt.Sprintf("%d directories searched (PATH and known bin dirs)", len(dirs)))
	}
	if !in.ProbeVersions {
		b.cover(scannerExec, "versions", contracts.CoveragePartial, "versions are inferred from install paths and package manifests only; run with --probe-versions to ask allowlisted binaries")
	}
	return b.result(), nil
}

func executableEntity(in *Input, name, category, p, resolved, where string, problems *[]string) contracts.Entity {
	exe := contracts.NewEntity(contracts.KindExecutable, "exe:"+p, name)
	exe.Path = p
	exe.Attributes.Category = category
	if resolved != p {
		exe.Attributes.ResolvedPath = resolved
	}
	exe.Evidence = []contracts.Evidence{ev(scannerExec, where, contracts.BasisObserved, p, "")}
	if resolved != p {
		exe.Evidence = append(exe.Evidence, ev(scannerExec, "symlink resolves to "+resolved, contracts.BasisObserved, p, ""))
	}
	if sum, err := hashFile(in.FS, resolved); err == nil {
		exe.SHA256 = sum
	} else {
		*problems = append(*problems, resolved+": hash: "+describeErr(err))
	}
	origin, why := inferInstallOrigin(in, resolved, p)
	exe.InstallOrigin = origin
	exe.Evidence = append(exe.Evidence, ev(scannerExec, "install origin "+string(origin)+": "+why, contracts.BasisInferred, resolved, ""))
	if v, basis, src := inferVersion(in, resolved); v != "" {
		exe.Version = v
		exe.Evidence = append(exe.Evidence, ev(scannerExec, "version "+v+" from "+src, basis, resolved, ""))
	}
	return exe
}

func linkAgentBinary(in *Input, b *builder, w wanted, exe contracts.Entity, v identVerdict) {
	var agent contracts.Entity
	confirm := ev(scannerExec, "program "+w.name+" "+v.why, contracts.BasisInferred, exe.Path, "")
	if v.state == identConfirmed {
		confirm = ev(scannerExec, "program "+w.name+" confirmed: "+v.why, contracts.BasisObserved, exe.Path, "")
	}
	switch {
	case w.agentID != "":
		e, _ := in.Registry.ByID(w.agentID)
		agent = agentEntity(e)
		agent.Evidence = []contracts.Evidence{ev(scannerExec, "agent executable "+w.name+" present", contracts.BasisObserved, exe.Path, "")}
		if v.state != identNoRule {
			agent.Evidence = append(agent.Evidence, confirm)
		}
	case w.agentTool:
		agent = contracts.NewEntity(contracts.KindAgent, w.name, w.name)
		agent.Attributes.SupportsHooks = "unknown"
		agent.Evidence = []contracts.Evidence{ev(scannerExec, "binary name matches a known agent CLI (no registry entry)", contracts.BasisInferred, exe.Path, "")}
		if v.state != identNoRule {
			agent.Evidence = append(agent.Evidence, confirm)
		}
		b.cover(scannerExec, "agent:"+w.name, contracts.CoveragePartial, "known only by its program name: its config files, MCP servers and credentials are not parsed (no verified config locations in the registry); register it with 'thrianta inventory add --config ...' to include them")
	default:
		return
	}
	agent.Path, agent.Version, agent.InstallOrigin = exe.Path, exe.Version, exe.InstallOrigin
	b.entity(agent)
	b.edge(exe.ID, contracts.RelLaunches, agent.ID, contracts.EdgeConfigured, ev(scannerExec, "first "+w.name+" on the search path", contracts.BasisInferred, exe.Path, ""))
}

func hashFile(f fsview.FS, p string) (string, error) {
	rc, err := f.Open(p)
	if err != nil {
		return "", err
	}
	defer rc.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(rc, maxHashBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxHashBytes {
		return "", fsview.ErrTooLarge
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// inferInstallOrigin classifies an install by path. Basis is always inferred.
func inferInstallOrigin(in *Input, resolved, orig string) (contracts.InstallOrigin, string) {
	for _, e := range in.Registry.Entries {
		for _, t := range e.VendorInstallDirs.For(in.OS) {
			if d, ok := in.Paths.Expand(t); ok && (fsview.HasPrefixDir(resolved, d) || fsview.HasPrefixDir(orig, d)) {
				return contracts.InstallVendorInstaller, "path is inside " + e.Name + " vendor install dir " + d
			}
		}
	}
	for _, p := range []string{resolved, orig} {
		lp := strings.ToLower(p)
		switch {
		case strings.Contains(lp, "/node_modules/") || strings.Contains(lp, "/.npm-global/") || strings.Contains(lp, "/.nvm/") || strings.Contains(lp, "/appdata/roaming/npm/"):
			return contracts.InstallNPM, "path is inside an npm prefix or node_modules"
		case strings.Contains(lp, "/pipx/venvs/") || strings.Contains(lp, "/site-packages/") || strings.Contains(lp, "/.venv/") || strings.Contains(lp, "/pipx/"):
			return contracts.InstallPip, "path is inside a Python virtualenv or pipx venv"
		case strings.Contains(lp, "/uv/tools/"):
			return contracts.InstallPip, "path is inside a uv tool environment"
		case strings.Contains(lp, "/.cargo/bin/"):
			return contracts.InstallCargo, "path is inside ~/.cargo/bin"
		case strings.HasPrefix(lp, "/opt/homebrew/") || strings.HasPrefix(lp, "/usr/local/cellar/") || strings.HasPrefix(lp, "/usr/local/caskroom/") || strings.HasPrefix(lp, "/home/linuxbrew/") || strings.HasPrefix(lp, "/usr/local/opt/"):
			return contracts.InstallBrew, "path is inside a Homebrew prefix"
		}
	}
	lp := strings.ToLower(resolved)
	switch in.OS {
	case platform.Linux:
		for _, d := range []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/usr/libexec/", "/usr/share/", "/usr/lib64/"} {
			if strings.HasPrefix(lp, d) {
				return contracts.InstallSystemPackage, "path is in a distribution-managed directory " + d
			}
		}
	case platform.Darwin:
		for _, d := range []string{"/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/system/"} {
			if strings.HasPrefix(lp, d) {
				return contracts.InstallSystemPackage, "path is in a system directory " + d
			}
		}
	case platform.Windows:
		if strings.HasPrefix(lp, "c:/windows/") {
			return contracts.InstallSystemPackage, "path is in C:/Windows"
		}
	}
	return contracts.InstallUnknown, "no install-origin rule matched"
}

var versionRE = regexp.MustCompile(`\bv?(\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.\-]+)?)\b`)

// inferVersion reads a version without executing anything: from a vendor
// versions directory name or an npm package.json next to the binary.
var pyToolRE = regexp.MustCompile(`^(.*/(?:pipx/venvs|uv/tools)/([^/]+))/bin/[^/]+$`)

var brewVersionRE = regexp.MustCompile(`^([0-9]+\.[0-9]+(?:\.[0-9]+)*)(?:$|[_,])`)

var leadingSemverRE = regexp.MustCompile(`^v?([0-9]+\.[0-9]+\.[0-9]+)(?:$|[-+_])`)

func inferVersion(in *Input, resolved string) (string, contracts.Basis, string) {
	if base := fsview.Base(resolved); exactSemverRE.MatchString(base) && strings.Contains(fsview.Dir(resolved), "version") {
		return strings.TrimPrefix(base, "v"), contracts.BasisInferred, "versioned install directory name"
	}
	// .../releases/0.179.0-x86_64-unknown-linux-musl/bin/codex,
	// .../versions/2.1.300/... : a release directory below the binary
	segs := strings.Split(resolved, "/")
	for i := 1; i < len(segs)-1; i++ {
		if d := strings.ToLower(segs[i-1]); d == "releases" || d == "versions" {
			if m := leadingSemverRE.FindStringSubmatch(segs[i]); m != nil {
				return m[1], contracts.BasisInferred, "release directory name in the install path"
			}
		}
	}
	// Homebrew: .../Cellar/<formula>/<version>/..., .../Caskroom/<cask>/<version>/...
	for i := 2; i < len(segs)-1; i++ {
		if d := segs[i-2]; d == "Cellar" || d == "Caskroom" {
			if m := brewVersionRE.FindStringSubmatch(segs[i]); m != nil {
				return m[1], contracts.BasisInferred, "Homebrew directory name in the install path"
			}
		}
	}
	if v, dir := pythonToolVersion(in, resolved); v != "" {
		return v, contracts.BasisDeclared, "Python package metadata " + dir
	}
	if i := strings.Index(resolved, "/node_modules/"); i >= 0 {
		rest := resolved[i+len("/node_modules/"):]
		parts := strings.Split(rest, "/")
		pkg := parts[0]
		if strings.HasPrefix(pkg, "@") && len(parts) > 1 {
			pkg += "/" + parts[1]
		}
		pj := resolved[:i] + "/node_modules/" + pkg + "/package.json"
		if data, err := fsview.ReadFile(in.FS, pj, 1<<20); err == nil {
			var m struct {
				Version string `json:"version"`
			}
			if json.Unmarshal(data, &m) == nil && m.Version != "" && len(m.Version) <= maxVersionLen && versionRE.MatchString(m.Version) {
				return m.Version, contracts.BasisDeclared, "npm package.json " + pj
			}
		}
	}
	if i := strings.LastIndex(resolved, macAppMain); in.OS == platform.Darwin && i >= 0 {
		app := resolved[:i+len(".app")]
		if info, _ := readAppInfo(in, app); info.version != "" {
			return info.version, contracts.BasisDeclared, "the application's Info.plist " + app + appInfoPlist
		}
	}
	return "", "", ""
}

// pythonToolVersion reads the version of a program in a pipx or uv tool venv
// (.../uv/tools/<package>/bin/<program>) from the name of the package's
// metadata folder: lib/python3.13/site-packages/aider_chat-0.86.1.dist-info.
func pythonToolVersion(in *Input, resolved string) (version, dir string) {
	m := pyToolRE.FindStringSubmatch(resolved)
	if m == nil {
		return "", ""
	}
	libs, err := in.FS.ReadDir(m[1] + "/lib")
	if err != nil {
		return "", ""
	}
	for _, l := range libs {
		sp := m[1] + "/lib/" + l.Name() + "/site-packages"
		pkgs, err := in.FS.ReadDir(sp)
		if err != nil {
			continue
		}
		for _, p := range pkgs {
			name, ver, ok := strings.Cut(strings.TrimSuffix(p.Name(), ".dist-info"), "-")
			if ok && strings.HasSuffix(p.Name(), ".dist-info") && eqPy(name, m[2]) && len(ver) <= maxVersionLen && versionRE.FindString(ver) == ver {
				return ver, sp + "/" + p.Name()
			}
		}
	}
	return "", ""
}

func probeVersion(ctx context.Context, in *Input, exe *contracts.Entity, p string) {
	res, err := in.Runner.Run(ctx, runner.Cmd{Path: p, Args: []string{"--version"}})
	if err != nil && res.Output == "" {
		exe.Evidence = append(exe.Evidence, ev(scannerExec, "version probe failed: "+probeErr(err), contracts.BasisObserved, p, ""))
		return
	}
	if m := versionRE.FindStringSubmatch(res.Output); m != nil {
		exe.Version = m[1]
		exe.Evidence = append(exe.Evidence, ev(scannerExec, "version "+m[1]+" reported by --version", contracts.BasisObserved, p, ""))
	}
}

func probeErr(err error) string {
	if errors.Is(err, runner.ErrDenied) {
		return "denied by runner"
	}
	s := err.Error()
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}
