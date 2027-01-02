package watch

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// Get is what a command would download from a registry of packages.
type Get struct {
	Type  string   // "npm" or "pypi"
	Specs []string // as the command names them: "left-pad@1.3.0", "requests==2.1"
	// The project in this folder says which ones: one of these lock files, there or
	// in a folder above, or else the file with the names.
	Dir   string
	Locks []string
	Names string
	Files []string // lists of requirements for pip
}

// Options with a value, which is no name of a package.
var (
	npmValues = set("--prefix -C --dir --cwd --workspace --filter -F --registry --tag --omit --include --cache --userconfig --loglevel --package --call --install-strategy --save-prefix")
	pyValues  = set("-r --requirement --requirements --with-requirements -c --constraint --constraints -e --editable --with-editable -i -P -C --index-url --extra-index-url --index --default-index -f --find-links -t --target --prefix --root --python -p --python-version --platform --python-platform --with --from --spec --group --extra --optional -G --only-binary --no-binary --proxy --timeout --retries --cache-dir --log --src --directory --project --package --suffix --pip-args")
	lockFiles = map[string][]string{"npm": {"npm-shrinkwrap.json", "package-lock.json"}, "yarn": {"yarn.lock"}, "pnpm": {"pnpm-lock.yaml"}, "bun": {"bun.lock"},
		"uv": {"uv.lock"}, "poetry": {"poetry.lock"}}
	npmGets = set("install i in ins inst isntall add ci clean-install install-test it")
)

// gets notes the packages that a command downloads. Only npm and PyPI, because
// there are lists of known malware and of well-known names for these.
// ponytail: an option that is missing above makes its value look like a package;
// that gives a question only if the value is also called like malware.
func (w *planned) gets(p *proc) {
	if len(p.argv) == 0 {
		return
	}
	n, args := path.Base(p.argv[0]), p.argv[1:]
	if i := slices.Index(args, "-m"); strings.HasPrefix(n, "python") && i >= 0 && i+1 < len(args) {
		n, args = args[i+1], args[i+2:]
	} else if file, ok := p.script(); n == "node" && ok && file != "" { // npm-cli.js install …
		n, args = p.name(), args[slices.Index(args, file)+1:]
	}
	if strings.HasPrefix(n, "pip") && n != "pipx" {
		n = "pip" // pip3.12
	}
	switch n {
	case "npm", "pnpm", "yarn", "bun", "npx", "pnpx", "bunx":
		w.getsNpm(n, args)
	case "pip", "uv", "uvx", "pipx", "poetry":
		w.getsPython(n, args)
	}
}

// options splits arguments into options with their values, and the others.
func options(args []string, valued func(string) bool) (opt map[string][]string, plain []string) {
	opt = map[string][]string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch name, v, ok := strings.Cut(a, "="); {
		case a == "--":
			return opt, append(plain, args[i+1:]...)
		case !strings.HasPrefix(a, "-"):
			plain = append(plain, a)
		case ok:
			opt[name] = append(opt[name], v)
		case valued(a) && i+1 < len(args):
			i++
			opt[a] = append(opt[a], args[i])
		}
	}
	return opt, plain
}

func first(l []string) []string { return l[:min(1, len(l))] }

func (w *planned) getsNpm(n string, args []string) {
	runs := n == "npx" || n == "pnpx" || n == "bunx"
	runs = runs || slices.ContainsFunc(args, func(a string) bool { return a == "exec" || a == "x" || a == "dlx" })
	opt, plain := options(args, func(a string) bool {
		// "-p" and "-w" have a value in some of these programs only.
		return npmValues[a] || runs && (a == "-p" || a == "-c") || n == "npm" && a == "-w"
	})
	dir := w.cwd
	for _, o := range []string{"--prefix", "-C", "--dir", "--cwd"} {
		if v := opt[o]; len(v) > 0 {
			dir = w.abs(v[0])
		}
	}
	dir = project(dir, "package.json")
	started := func(l []string) []string {
		if given := append(opt["-p"], opt["--package"]...); len(given) > 0 {
			return given
		}
		if l = first(l); len(l) > 0 && dir != "" {
			if _, err := os.Stat(dir + "/node_modules/.bin/" + path.Base(l[0])); err == nil {
				return nil // it is there already
			}
		}
		return l
	}
	g := Get{Type: "npm"}
	sub := ""
	if n == "npx" || n == "pnpx" || n == "bunx" {
		g.Specs = started(plain)
	} else {
		if n == "yarn" && len(plain) == 0 {
			plain = []string{"install"}
		}
		if n == "yarn" && len(plain) > 1 && plain[0] == "global" {
			plain = plain[1:]
		}
		if len(plain) == 0 {
			return
		}
		sub, plain = plain[0], plain[1:]
	}
	switch {
	case npmGets[sub]:
		if g.Specs = plain; len(plain) == 0 {
			g.Dir, g.Locks, g.Names = dir, lockFiles[n], "package.json"
		}
	case sub == "exec" || sub == "x" || sub == "dlx":
		if sub != "exec" || n == "npm" { // those of pnpm and yarn only start what is there
			g.Specs = started(plain)
		}
	case (sub == "create" || sub == "init" || sub == "innit") && len(plain) > 0:
		g.Specs = []string{creator(plain[0])}
	}
	w.get(g)
}

// creator is the package that "npm create NAME" starts.
func creator(name string) string {
	scope, own, scoped := strings.Cut(name, "/")
	if !strings.HasPrefix(name, "@") || name == "@" {
		return "create-" + name
	}
	if scoped {
		return scope + "/create-" + own
	}
	if i := strings.LastIndex(name, "@"); i > 0 { // @scope@1.0.0
		return name[:i] + "/create" + name[i:]
	}
	return name + "/create"
}

// project is the folder of the file that describes the project, or "".
func project(dir, file string) string {
	for filepath.IsAbs(filepath.FromSlash(dir)) {
		if st, err := os.Stat(dir + "/" + file); err == nil && st.Mode().IsRegular() {
			return dir
		}
		up := path.Dir(dir)
		if up == dir {
			break
		}
		dir = up
	}
	return ""
}

func (w *planned) getsPython(n string, args []string) {
	opt, plain := options(args, func(a string) bool { return pyValues[a] })
	sub := ""
	if n != "uvx" && len(plain) > 0 {
		sub, plain = plain[0], plain[1:]
	}
	if n == "uv" && (sub == "pip" || sub == "tool") && len(plain) > 0 {
		sub, plain = sub+" "+plain[0], plain[1:]
	}
	g := Get{Type: "pypi"}
	for _, o := range []string{"-r", "--requirement", "--requirements", "--with-requirements"} {
		for _, f := range opt[o] {
			g.Files = append(g.Files, w.abs(f))
		}
	}
	switch n + " " + sub {
	case "pip install", "pip download", "pip wheel", "uv pip install", "uv add", "poetry add", "uv tool install", "pipx install":
		g.Specs = plain
	case "uvx ", "uv tool run", "pipx run":
		if g.Specs = append(opt["--from"], opt["--spec"]...); len(g.Specs) == 0 {
			g.Specs = first(plain)
		}
	case "pipx inject":
		g.Specs = plain[min(1, len(plain)):]
	case "uv run", "uv sync", "poetry install", "poetry sync":
		dir := w.cwd
		for _, o := range []string{"--project", "--directory", "-P", "-C"} {
			if v := opt[o]; len(v) > 0 {
				dir = w.abs(v[0])
			}
		}
		g.Dir, g.Locks, g.Names = project(dir, "pyproject.toml"), lockFiles[n], "pyproject.toml"
	case "uv pip sync":
		for _, f := range plain {
			g.Files = append(g.Files, w.abs(f))
		}
	default:
		return
	}
	for _, l := range opt["--with"] {
		g.Specs = append(g.Specs, strings.Split(l, ",")...)
	}
	w.get(g)
}

func (w *planned) get(g Get) {
	if g.Dir == "" {
		g.Locks, g.Names = nil, ""
	}
	if len(g.Specs)+len(g.Files) > 0 || g.Dir != "" {
		w.new.Gets = append(w.new.Gets, g)
	}
}
