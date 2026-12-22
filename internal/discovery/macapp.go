package discovery

import (
	"encoding/xml"
	"errors"
	"io/fs"
	"strings"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/discovery/registry"
	"github.com/alvinneal/Thrianta/internal/fsview"
	"github.com/alvinneal/Thrianta/internal/platform"
)

// On macOS a desktop program is an application folder (Claude.app) that is
// usually not on PATH. Its main program is <app>/Contents/MacOS/<name>.

const macAppMain = ".app/Contents/MacOS/"

// scanMacApps lists registry entries whose application folder is installed,
// for all users or for this user only.
func scanMacApps(in *Input, b *builder) (problems []string) {
	if in.OS != platform.Darwin {
		return nil
	}
	for _, e := range in.Registry.Entries {
		for _, app := range e.MacApps {
			for _, dir := range platform.MacAppDirs(in.Paths) {
				p := fsview.Join(dir, app)
				plist := p + "/Contents/Info.plist" // every application has one
				if _, err := in.FS.Stat(plist); err != nil {
					if errors.Is(err, fs.ErrPermission) {
						problems = append(problems, p+": permission denied")
					}
					continue
				}
				ent := agentEntity(e)
				ent.Path = p
				ent.Evidence = []contracts.Evidence{ev(scannerExec, "application "+app+" installed", contracts.BasisObserved, p, "")}
				if data, err := fsview.ReadFile(in.FS, plist, 1<<20); err == nil {
					if v := plistVersion(data); v != "" {
						ent.Version = v
						ent.Evidence = append(ent.Evidence, ev(scannerExec, "version "+v+" from the application's Info.plist", contracts.BasisDeclared, plist, "CFBundleShortVersionString"))
					}
				}
				b.entity(ent)
			}
		}
	}
	return problems
}

// plistVersion reads CFBundleShortVersionString from an XML property list.
// It returns "" for the binary format and for anything that is not a version.
func plistVersion(data []byte) string {
	d := xml.NewDecoder(strings.NewReader(string(data)))
	d.Strict = false
	want := false
	for {
		tok, err := d.Token()
		if err != nil {
			return ""
		}
		se, ok := tok.(xml.StartElement)
		if !ok || (se.Name.Local != "key" && se.Name.Local != "string") {
			continue
		}
		var s string
		if err := d.DecodeElement(&s, &se); err != nil {
			return ""
		}
		s = strings.TrimSpace(s)
		if want {
			if len(s) <= maxVersionLen && versionRE.FindString(s) == s {
				return s
			}
			return ""
		}
		want = se.Name.Local == "key" && s == "CFBundleShortVersionString"
	}
}

// macAppOf returns the registry entry whose application's main program this
// executable is, and the application folder. The folder name is compared
// exactly: Claude Desktop is Claude.app, while a "claude" program elsewhere
// is Claude Code.
func macAppOf(in *Input, entries []registry.Entry, exe string) (*registry.Entry, string) {
	if in.OS != platform.Darwin {
		return nil, ""
	}
	i := strings.LastIndex(exe, macAppMain)
	if i < 0 {
		return nil, ""
	}
	folder := exe[:i+len(".app")]
	for j := range entries {
		for _, app := range entries[j].MacApps {
			if fsview.Base(folder) == app {
				return &entries[j], folder
			}
		}
	}
	return nil, ""
}

// isOtherMacApp reports a desktop application whose name differs from an
// agent's program name only in case: Codex.app runs "Codex", the CLI is
// "codex". macOS names are matched without case elsewhere.
func isOtherMacApp(in *Input, exe, program string) bool {
	base := fsview.Base(exe)
	return in.OS == platform.Darwin && strings.Contains(exe, macAppMain) && base != program && strings.EqualFold(base, program)
}

// isXcodeStub reports a program that macOS ships as a placeholder for the
// Xcode command line tools. Running it without them opens an install dialog.
func isXcodeStub(in *Input, p string) bool {
	if in.OS != platform.Darwin || (p != "/usr/bin/git" && p != "/usr/bin/python3") {
		return false
	}
	for _, d := range []string{"/Library/Developer/CommandLineTools", "/Applications/Xcode.app"} {
		if _, err := in.FS.Stat(d); err == nil {
			return false
		}
	}
	return true
}
