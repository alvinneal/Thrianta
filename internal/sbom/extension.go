package sbom

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path"
	"strings"
)

const extensionType = "vscode-extension"

// extension lists the editor extension that brings a server, and the npm
// packages in it. The server stays unresolved: the extension decides only while
// it runs what it starts, and running it to find out could start malware.
func (s *scanner) extension(r *Result, declared map[string]bool) {
	dir, err := s.fs.EvalSymlinks(r.Server.Extension)
	if err != nil {
		r.Reason = "its editor extension is not where the last scan found it. After an update of the extension, run \"thrianta scan\""
		return
	}
	r.Reason = "it comes from an editor extension, which decides only while it runs what it starts"
	r.Roots = []string{s.loadExtension(dir)}
	s.closure(r, declared)
}

// loadExtension returns the Dir of the extension in this folder. It is the main
// file, as with add-ons: another server can start from the same folder, and is
// an npm package then.
func (s *scanner) loadExtension(dir string) string {
	p := &Package{Type: extensionType, fs: s.fs, codeDir: dir, Dir: path.Join(dir, "package.json")}
	if s.pkgs[p.Dir] != nil {
		return p.Dir
	}
	s.pkgs[p.Dir] = p
	m, err := s.manifest(dir)
	if err != nil {
		p.Gaps = append(p.Gaps, "package.json cannot be read, so its version is unknown")
	}
	p.Name, p.Version = strings.ToLower(text(m["publisher"])+"."+text(m["name"])), text(m["version"])
	if p.Name == "." {
		p.Name = path.Base(dir)
	}
	p.extras, _ = s.children(dir) // what is odd there is in the fingerprint
	// VS Code keeps notes in package.json, and some extensions have a cache in
	// their own folder. Neither is a change of the extension.
	sum, err := s.fingerprint(dir, func(r string) bool { return path.Base(r) == ".cache" || m != nil && r == "package.json" })
	if err != nil {
		p.Gaps = append(p.Gaps, "files could not be fingerprinted: "+err.Error())
		return p.Dir
	}
	delete(m, "__metadata")
	b, err := json.Marshal(m)
	if err != nil {
		p.Gaps = append(p.Gaps, "package.json could not be fingerprinted")
		return p.Dir
	}
	h := sha256.Sum256(append([]byte(sum), b...))
	p.Fingerprint = hex.EncodeToString(h[:])
	return p.Dir
}
