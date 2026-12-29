package discovery

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io/fs"
	"regexp"
	"strings"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/discovery/registry"
	"github.com/alvinneal/Thrianta/internal/fsview"
	"github.com/alvinneal/Thrianta/internal/platform"
)

// On macOS a desktop program is an application folder (Claude.app) that is
// usually not on PATH. Its main program is <app>/Contents/MacOS/<name>.

const macAppMain = ".app/Contents/MacOS/"

// scanMacApps lists registry entries whose application is installed, for
// all users or for this user only.
func scanMacApps(in *Input, b *builder) (problems []string) {
	if in.OS != platform.Darwin {
		return nil
	}
	for _, dir := range platform.MacAppDirs(in.Paths) {
		apps, err := in.FS.ReadDir(dir)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				problems = append(problems, dir+": permission denied")
			}
			continue
		}
		for _, a := range apps {
			if !strings.HasSuffix(a.Name(), ".app") {
				continue
			}
			p := fsview.Join(dir, a.Name())
			info, ok := readAppInfo(in, p)
			e := macAppEntry(in.Registry.Entries, p, info)
			if e == nil || !ok {
				continue
			}
			ent := agentEntity(*e)
			ent.Path = p
			fact := "application " + a.Name() + " installed"
			if info.bundleID != "" {
				fact += " (bundle identifier " + info.bundleID + ")"
			}
			ent.Evidence = []contracts.Evidence{ev(scannerExec, fact, contracts.BasisObserved, p, "")}
			if info.version != "" {
				ent.Version = info.version
				ent.Evidence = append(ent.Evidence, ev(scannerExec, "version "+info.version+" from the application's Info.plist", contracts.BasisDeclared, p+appInfoPlist, "CFBundleShortVersionString"))
			}
			b.entity(ent)
		}
	}
	return problems
}

const appInfoPlist = "/Contents/Info.plist"

type appInfo struct{ bundleID, version string }

var bundleIDRE = regexp.MustCompile(`^[A-Za-z0-9.\-]{1,155}$`)

// readAppInfo reads an application folder's Info.plist. ok is false if there
// is none, so the folder is not an application.
func readAppInfo(in *Input, app string) (info appInfo, ok bool) {
	data, err := fsview.ReadFile(in.FS, app+appInfoPlist, 1<<20)
	if err != nil {
		return info, false
	}
	kv := plistStrings(data, "CFBundleIdentifier", "CFBundleShortVersionString")
	if v := kv["CFBundleIdentifier"]; bundleIDRE.MatchString(v) {
		info.bundleID = v
	}
	if v := kv["CFBundleShortVersionString"]; len(v) <= maxVersionLen && versionRE.FindString(v) == v {
		info.version = v
	}
	return info, true
}

// plistStrings reads string values from an XML property list. The binary
// format gives none: the application is then matched by folder name only.
func plistStrings(data []byte, keys ...string) map[string]string {
	out := map[string]string{}
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = false
	key := ""
	for {
		tok, err := d.Token()
		if err != nil {
			return out
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local == "plist" || se.Name.Local == "dict" || se.Name.Local == "array" {
			continue
		}
		var s string
		if err := d.DecodeElement(&s, &se); err != nil {
			return out
		}
		if se.Name.Local == "string" && contains(keys, key) && out[key] == "" {
			out[key] = strings.TrimSpace(s)
		}
		key = ""
		if se.Name.Local == "key" {
			key = strings.TrimSpace(s)
		}
	}
}

// macAppEntry returns the registry entry of an application. The bundle
// identifier decides first, because vendors rename applications (Cursor
// ships as "Grok Build.app"). The folder name is compared exactly: Claude
// Desktop is Claude.app, while a "claude" program elsewhere is Claude Code.
func macAppEntry(entries []registry.Entry, app string, info appInfo) *registry.Entry {
	for i := range entries {
		if info.bundleID != "" && contains(entries[i].MacBundleIDs, info.bundleID) {
			return &entries[i]
		}
	}
	for i := range entries {
		if contains(entries[i].MacApps, fsview.Base(app)) {
			return &entries[i]
		}
	}
	return nil
}

// macAppOf returns the registry entry whose application's main program this
// executable is, and the application folder.
func macAppOf(in *Input, entries []registry.Entry, exe string) (*registry.Entry, string) {
	i := strings.LastIndex(exe, macAppMain)
	if in.OS != platform.Darwin || i < 0 {
		return nil, ""
	}
	app := exe[:i+len(".app")]
	info, _ := readAppInfo(in, app)
	if e := macAppEntry(entries, app, info); e != nil {
		return e, app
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
