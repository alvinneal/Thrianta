package discovery

import (
	"bytes"
	"encoding/binary"
	"io"
	"regexp"
	"strings"
	"sync"

	"github.com/alvinneal/Thrianta/internal/discovery/registry"
	"github.com/alvinneal/Thrianta/internal/fsview"
)

// Confirming that a program named like an agent is that agent, without
// running it (registry/identities.yaml). Everything here reads files only.

type identState int

const (
	identNoRule      identState = iota // no identity rule for this name
	identConfirmed                     // package, module or install dir matches
	identByName                        // nothing to check; the name is distinctive
	identShim                          // a launcher that installs the agent on first use
	identOther                         // provably a different program
	identUnconfirmed                   // nothing to check and the name collides with other software
)

type identVerdict struct {
	state identState
	why   string // plain-language reason, for evidence and coverage
}

// accepted reports whether the program counts as the agent.
func (v identVerdict) accepted() bool {
	return v.state == identConfirmed || v.state == identByName || v.state == identNoRule
}

// provenance is where a program comes from, as far as files show.
type provenance struct {
	kind string // npm | python | go | ""
	name string // package, module or Go module path
}

type identCache struct {
	mu sync.Mutex
	m  map[string]identVerdict
}

// identify decides whether the program at p (resolved: symlink target) is
// the agent called name.
func identify(in *Input, name, p, resolved string) identVerdict {
	rule, ok := in.Registry.Identities[strings.ToLower(name)]
	if !ok {
		return identVerdict{state: identNoRule}
	}
	key := strings.ToLower(name) + "\x00" + p + "\x00" + resolved
	if in.idents == nil {
		in.idents = &identCache{m: map[string]identVerdict{}}
	}
	in.idents.mu.Lock()
	v, hit := in.idents.m[key]
	in.idents.mu.Unlock()
	if hit {
		return v
	}
	v = identifyUncached(in, name, rule, p, resolved)
	in.idents.mu.Lock()
	in.idents.m[key] = v
	in.idents.mu.Unlock()
	return v
}

func identifyUncached(in *Input, name string, rule registry.Identity, p, resolved string) identVerdict {
	if resolved == "" {
		resolved = p
	}
	for _, s := range rule.ShimPaths {
		if strings.Contains(resolved, s) || strings.Contains(p, s) {
			return identVerdict{identShim, "a launcher that installs " + name + " on first use (" + resolved + "), not the agent itself"}
		}
	}
	for _, t := range rule.Paths {
		if d, ok := in.Paths.Expand(strings.TrimSuffix(t, "/")); ok && (fsview.HasPrefixDir(resolved, d) || fsview.HasPrefixDir(p, d)) {
			return identVerdict{identConfirmed, "installed in its own install directory " + d}
		}
	}
	checkGo := len(rule.Go) > 0 || rule.Collides
	pr := programProvenance(in, resolved, checkGo)
	switch pr.kind {
	case "npm":
		if matchAny(pr.name, rule.NPM, eqFold) {
			return identVerdict{identConfirmed, "installed from npm package " + pr.name}
		}
		return identVerdict{identOther, "it comes from npm package " + pr.name + ", not from " + orList(rule.NPM)}
	case "python":
		if matchAny(pr.name, rule.Python, eqPy) {
			return identVerdict{identConfirmed, "installed from Python package " + pr.name}
		}
		return identVerdict{identOther, "it is Python package " + pr.name + ", not " + orList(rule.Python)}
	case "go":
		if matchAny(pr.name, rule.Go, goModMatch) {
			return identVerdict{identConfirmed, "Go program " + pr.name}
		}
		if checkGo {
			return identVerdict{identOther, "it is the Go program " + pr.name}
		}
	}
	for _, t := range rule.ConfirmDirs.For(in.OS) {
		if d, ok := in.Paths.Expand(t); ok {
			if info, err := in.FS.Stat(d); err == nil && info.IsDir() {
				return identVerdict{identConfirmed, "its config directory " + d + " exists"}
			}
		}
	}
	if rule.Collides {
		return identVerdict{identUnconfirmed, "could not confirm it is the " + name + " agent (" + rule.CollidesWith + ")"}
	}
	return identVerdict{identByName, "identified by its name (no package information to check)"}
}

func orList(s []string) string {
	if len(s) == 0 {
		return "the agent's package"
	}
	return strings.Join(s, " or ")
}

func matchAny(x string, list []string, eq func(a, b string) bool) bool {
	for _, y := range list {
		if eq(x, y) {
			return true
		}
	}
	return false
}

func eqFold(a, b string) bool { return strings.EqualFold(a, b) }

func normPy(s string) string {
	return strings.NewReplacer("_", "-", ".", "-").Replace(strings.ToLower(s))
}

func eqPy(a, b string) bool { return normPy(a) == normPy(b) }

func goModMatch(path, mod string) bool {
	return path == mod || strings.HasPrefix(path, mod+"/")
}

var (
	nodeModulesRE = regexp.MustCompile(`node_modules[\\/]((?:@[^\\/"'\s]+[\\/])?[^\\/"'\s]+)`)
	pyImportRE    = regexp.MustCompile(`(?m)^\s*(?:from|import)\s+([A-Za-z_][A-Za-z0-9_]*)`)
	pyVenvRE      = regexp.MustCompile(`/(?:pipx/venvs|uv/tools|pipx/\.cache)/([^/\s]+)/`)
)

// programProvenance reads where a program comes from: its path, the first
// bytes of a launch script, or the build info of a Go binary.
func programProvenance(in *Input, p string, checkGo bool) provenance {
	slash := strings.ReplaceAll(p, "\\", "/")
	if m := nodeModulesRE.FindAllStringSubmatch(slash, -1); len(m) > 0 {
		return provenance{"npm", strings.ReplaceAll(m[len(m)-1][1], "\\", "/")}
	}
	if m := pyVenvRE.FindStringSubmatch(strings.ToLower(slash)); m != nil {
		return provenance{"python", m[1]}
	}
	head, err := readHead(in.FS, p, 4096)
	if err != nil {
		return provenance{}
	}
	// launch scripts: Python console scripts, npm sh and .cmd shims
	if bytes.HasPrefix(head, []byte("#!")) || isShimExt(p) {
		text := string(head)
		first, _, _ := strings.Cut(text, "\n")
		if m := pyVenvRE.FindStringSubmatch(strings.ToLower(strings.ReplaceAll(first, "\\", "/"))); m != nil {
			return provenance{"python", m[1]}
		}
		if m := nodeModulesRE.FindStringSubmatch(text); m != nil {
			return provenance{"npm", strings.ReplaceAll(m[1], "\\", "/")}
		}
		if strings.Contains(first, "python") {
			for _, m := range pyImportRE.FindAllStringSubmatch(text, -1) {
				if m[1] != "sys" && m[1] != "re" && m[1] != "os" {
					return provenance{"python", m[1]}
				}
			}
		}
		return provenance{}
	}
	if checkGo {
		if mod := goMainPath(in.FS, p); mod != "" {
			return provenance{"go", mod}
		}
	}
	return provenance{}
}

func isShimExt(p string) bool {
	l := strings.ToLower(p)
	return strings.HasSuffix(l, ".cmd") || strings.HasSuffix(l, ".ps1") || strings.HasSuffix(l, ".bat")
}

func readHead(f fsview.FS, p string, n int) ([]byte, error) {
	rc, err := f.Open(p)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	buf := make([]byte, n)
	k, err := io.ReadFull(rc, buf)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return nil, err
	}
	return buf[:k], nil
}

var goBuildInfoMagic = []byte("\xff Go buildinf:")

// maxGoScanBytes bounds how much of a file is searched for Go build info
// (the section sits near the start of real binaries).
const maxGoScanBytes = 512 << 20

// goModPathRE is what a Go module or package path can look like. Build
// info comes from an untrusted file, so anything else is ignored.
var goModPathRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~/+\-]{0,199}$`)

// goMainPath returns the main package path from the build info Go 1.18+
// embeds in every binary (the data debug/buildinfo reads), by streaming
// the file. It returns "" for anything else.
func goMainPath(f fsview.FS, p string) string {
	rc, err := f.Open(p)
	if err != nil {
		return ""
	}
	defer rc.Close()
	const chunk = 1 << 20
	const need = 32 + 64<<10 // header plus room for the module info
	var buf []byte
	var base int64 // file offset of buf[0]
	var total int64
	tmp := make([]byte, chunk)
	eof := false
	for !eof || len(buf) > 0 {
		if !eof {
			n, err := rc.Read(tmp)
			buf = append(buf, tmp[:n]...)
			total += int64(n)
			if err != nil || total > maxGoScanBytes {
				eof = true
			}
		}
		from := 0
		for {
			i := bytes.Index(buf[from:], goBuildInfoMagic)
			if i < 0 {
				break
			}
			i += from
			if !eof && len(buf)-i < need {
				break // read more before parsing
			}
			if (base+int64(i))%16 == 0 {
				if path := parseGoBuildInfo(buf[i:]); path != "" {
					return path
				}
			}
			from = i + 1
		}
		if eof {
			return ""
		}
		// keep a tail that may hold a magic split across reads, or a
		// candidate waiting for more data
		keep := len(goBuildInfoMagic) - 1
		if j := bytes.LastIndex(buf, goBuildInfoMagic); j >= 0 && len(buf)-j < need {
			keep = len(buf) - j
		}
		if keep > len(buf) {
			keep = len(buf)
		}
		base += int64(len(buf) - keep)
		buf = append(buf[:0], buf[len(buf)-keep:]...)
	}
	return ""
}

// parseGoBuildInfo parses the inline-string format (Go 1.18+): a 32-byte
// header, then the Go version and the module info as varint-prefixed strings.
func parseGoBuildInfo(b []byte) string {
	if len(b) < 32 || !bytes.HasPrefix(b, goBuildInfoMagic) {
		return ""
	}
	if ps := b[14]; ps != 4 && ps != 8 {
		return ""
	}
	if b[15]&2 == 0 {
		return "" // pre-1.18 pointer format: not supported
	}
	rest := b[32:]
	str := func() (string, bool) {
		n, k := binary.Uvarint(rest)
		if k <= 0 || n > uint64(len(rest)-k) {
			return "", false
		}
		s := string(rest[k : k+int(n)])
		rest = rest[k+int(n):]
		return s, true
	}
	ver, ok := str()
	if !ok || !strings.HasPrefix(ver, "go") {
		return ""
	}
	mod, ok := str()
	if !ok || len(mod) < 33 {
		return ""
	}
	mod = mod[16 : len(mod)-16] // sentinels around the module info
	var main, modPath string
	for _, line := range strings.Split(mod, "\n") {
		k, v, _ := strings.Cut(line, "\t")
		switch k {
		case "path":
			main = v
		case "mod":
			modPath, _, _ = strings.Cut(v, "\t")
		}
	}
	for _, cand := range []string{main, modPath} {
		if goModPathRE.MatchString(cand) {
			return cand
		}
	}
	return ""
}
