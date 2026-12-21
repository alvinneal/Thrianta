package discovery

import (
	"regexp"
	"strings"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/fsview"
)

var (
	exactSemverRE = regexp.MustCompile(`^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.\-+]+)?$`)
	digestRE      = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
)

func cmdBase(c string) string {
	b := strings.ToLower(fsview.Base(c))
	for _, ext := range []string{".exe", ".cmd", ".bat", ".ps1"} {
		b = strings.TrimSuffix(b, ext)
	}
	return b
}

// AnalyzeLauncher recognizes package-runner launches and whether the
// package version or image digest is pinned.
func AnalyzeLauncher(command string, args []string) *contracts.Launcher {
	switch b := cmdBase(command); b {
	case "cmd":
		// Windows configs commonly wrap launchers: cmd /c npx -y pkg
		if len(args) >= 2 && strings.EqualFold(args[0], "/c") {
			return AnalyzeLauncher(args[1], args[2:])
		}
	case "npx", "bunx", "pnpx":
		return npmLauncher(b, args)
	case "pnpm", "yarn", "bun", "npm":
		// "pnpm dlx pkg", "yarn dlx pkg", "npm exec pkg", "bun x pkg"
		if len(args) > 0 && (args[0] == "dlx" || args[0] == "exec" || args[0] == "x") {
			return npmLauncher(b+" "+args[0], args[1:])
		}
	case "uvx":
		return pyLauncher("uvx", args, map[string]bool{"--from": true, "--with": true, "--python": true, "-p": true, "--index": true, "--index-url": true})
	case "uv":
		if len(args) > 1 && args[0] == "tool" && args[1] == "run" {
			return pyLauncher("uvx", args[2:], map[string]bool{"--from": true, "--with": true, "--python": true, "-p": true})
		}
	case "pipx":
		if len(args) > 0 && args[0] == "run" {
			return pyLauncher("pipx", args[1:], map[string]bool{"--spec": true, "--python": true, "--pip-args": true, "--index-url": true})
		}
	case "docker", "podman", "nerdctl":
		if len(args) > 0 && args[0] == "run" {
			return containerLauncher(b, args[1:])
		}
		if len(args) > 1 && args[0] == "container" && args[1] == "run" {
			return containerLauncher(b, args[2:])
		}
	}
	return nil
}

func npmLauncher(kind string, args []string) *contracts.Launcher {
	spec := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			continue
		}
		if a == "-p" || a == "--package" {
			if i+1 < len(args) {
				spec = args[i+1]
				break
			}
			continue
		}
		if strings.HasPrefix(a, "--package=") {
			spec = strings.TrimPrefix(a, "--package=")
			break
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		spec = a
		break
	}
	if spec == "" {
		return nil
	}
	l := &contracts.Launcher{Kind: kind, PinKind: "none"}
	name, ver := spec, ""
	at := strings.LastIndex(spec, "@")
	if at > 0 { // index 0 is the scope marker
		name, ver = spec[:at], spec[at+1:]
	}
	l.Package = name
	switch {
	case strings.HasPrefix(spec, "file:") || strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") || strings.Contains(spec, "://") || strings.HasPrefix(spec, "git+"):
		l.Package, l.PinKind = spec, "none"
	case exactSemverRE.MatchString(ver):
		l.Version, l.PinKind, l.Pinned = ver, "exact", true
	case ver != "":
		l.Version = ver // range or dist-tag like "latest": mutable
	}
	return l
}

func pyLauncher(kind string, args []string, valueFlags map[string]bool) *contracts.Launcher {
	spec := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--from" || a == "--spec" {
			if i+1 < len(args) {
				spec = args[i+1]
				break
			}
		}
		if f, v, ok := strings.Cut(a, "="); ok && (f == "--from" || f == "--spec") {
			spec = v
			break
		}
		if valueFlags[a] {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		spec = a
		break
	}
	if spec == "" {
		return nil
	}
	l := &contracts.Launcher{Kind: kind, PinKind: "none", Package: spec}
	if n, v, ok := strings.Cut(spec, "=="); ok {
		l.Package, l.Version = n, v
		if !strings.ContainsAny(v, "*<>~!,") && v != "" {
			l.PinKind, l.Pinned = "exact", true
		}
	} else if n, v, ok := strings.Cut(spec, "@"); ok && !strings.Contains(spec, "://") {
		l.Package, l.Version = n, v
		if exactSemverRE.MatchString(v) || regexp.MustCompile(`^\d+(\.\d+)*$`).MatchString(v) {
			l.PinKind, l.Pinned = "exact", true
		}
	} else if i := strings.IndexAny(spec, "<>~!"); i > 0 {
		l.Package, l.Version = spec[:i], spec[i:]
	}
	return l
}

// docker/podman run flags that take a value.
var containerValueFlags = map[string]bool{
	"-e": true, "--env": true, "--env-file": true, "-v": true, "--volume": true, "-p": true, "--publish": true, "--name": true,
	"--network": true, "--net": true, "--mount": true, "-w": true, "--workdir": true, "--entrypoint": true, "-u": true, "--user": true,
	"-l": true, "--label": true, "--platform": true, "--pull": true, "-h": true, "--hostname": true, "--cpus": true, "-m": true,
	"--memory": true, "--add-host": true, "--cap-add": true, "--cap-drop": true, "--device": true, "--dns": true, "--security-opt": true,
	"--ulimit": true, "--tmpfs": true, "--log-driver": true, "--restart": true, "--gpus": true, "--ipc": true, "--pid": true, "--group-add": true,
	"--userns": true, "--runtime": true, "--stop-signal": true, "--health-cmd": true, "--cidfile": true, "--uts": true,
}

func containerLauncher(kind string, args []string) *contracts.Launcher {
	image := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "=") && containerValueFlags[a] {
				i++
			}
			continue
		}
		image = a
		break
	}
	if image == "" {
		return nil
	}
	l := &contracts.Launcher{Kind: kind, PinKind: "none", Package: image}
	if m := digestRE.FindString(image); m != "" {
		l.Package, l.Version, l.PinKind, l.Pinned = strings.TrimSuffix(image, m), m[1:], "digest", true
		return l
	}
	// tag: after the last ':' that follows the last '/'
	slash := strings.LastIndex(image, "/")
	if c := strings.LastIndex(image, ":"); c > slash {
		l.Package, l.Version = image[:c], image[c+1:]
		if l.Version != "latest" {
			// a tag pins a version label but is mutable; not a digest pin
			l.PinKind = "tag"
		}
	}
	return l
}
