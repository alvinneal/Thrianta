package watch

import (
	"encoding/json"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// What a script of the project would do is judged like a command, before it
// starts. This only finds more dangers. A script that cannot be read or
// understood gives no question of its own: too many good ones are like that.

const (
	maxScript  = 256 << 10
	maxScripts = 200 // of one command
)

var (
	shebangRE = regexp.MustCompile(`^#![ \t]*\S*?/(?:env[ \t]+(?:-S[ \t]+)?)?([a-zA-Z]+)[0-9.]*(?:[ \t]|$)`)
	// Programs of the system are not the agent's.
	systemRE = regexp.MustCompile(`^/(?:usr|bin|sbin|opt|nix|System|Library|Applications)/`)
)

// source returns the text of a script, also of one that the same command writes.
func (w *planned) source(file string) (string, bool) {
	if s, ok := w.made[file]; ok {
		return s, true
	}
	if systemRE.MatchString(file) {
		return "", false
	}
	st, err := os.Stat(file)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxScript {
		return "", false
	}
	f, err := os.Open(file)
	if err != nil {
		return "", false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxScript))
	return string(b), err == nil
}

// inside judges what is in a script. by is the program that runs it, or "" if
// its first line says so.
func (w *planned) inside(p *proc, file, by string, args []string, depth int) {
	if file = w.abs(file); w.looked[file] || len(w.looked) >= maxScripts {
		return
	}
	text, ok := w.source(file)
	if !ok {
		return
	}
	first, _, _ := strings.Cut(text, "\n")
	if by == "" {
		m := shebangRE.FindStringSubmatch(first)
		if m == nil {
			return
		}
		by = m[1]
	}
	if w.looked == nil {
		w.looked = map[string]bool{}
	}
	w.looked[file] = true
	defer func(old string) { w.within = old }(w.within)
	w.within = path.Base(file)
	if !shells[by] {
		if interpreter[by] {
			w.names(p, text)
			w.code(p, text, languages[by], path.Dir(file), depth)
		}
		return
	}
	w.apart(p, text, args, depth, p.argv[0] == "source" || p.argv[0] == ".")
}

// apart judges the text of a script. What it sets, and its errors, stay in it.
func (w *planned) apart(p *proc, text string, args []string, depth int, here bool) {
	shell, cwd, vars, line, programs, size := w.shell, w.cwd, w.vars, w.line, w.programs, w.size
	w.shell, w.line, w.vars = p, pipeState{}, map[string][]string{}
	for k, v := range vars {
		w.vars[k] = v
	}
	for i := range 9 {
		delete(w.vars, strconv.Itoa(i+1))
		if i < len(args) {
			w.vars[strconv.Itoa(i+1)] = args[i : i+1]
		}
	}
	if len(args) == 0 {
		args = []string{""}
	}
	w.vars["@"], w.vars["*"] = args, args
	err := w.text(text, depth+1)
	w.shell, w.line = shell, line
	if err != nil {
		w.programs, w.size = programs, size
	}
	if !here {
		w.cwd, w.vars = cwd, vars
	}
}

// names finds the names of secrets in the text of a program.
func (w *planned) names(p *proc, code string) {
	for _, x := range strings.FieldsFunc(code, func(r rune) bool { return strings.ContainsRune(" \t\n'\"`(),;[]{}<>|", r) }) {
		if s := secretIn(x); s != nil && strings.Contains(x, "/") && !w.temp(x) {
			w.b.secret(p, s, quote(x), w.say)
		}
	}
}

// packageScripts judges the scripts of package.json that a command such as "npm
// test" starts.
func (w *planned) packageScripts(p *proc, depth int) {
	var plain []string
	for _, a := range p.argv[1:] {
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") {
			plain = append(plain, a)
		}
	}
	if len(plain) == 0 {
		return
	}
	var names []string
	switch v := plain[0]; {
	case (v == "run" || v == "run-script" || v == "rum") && len(plain) > 1:
		names = []string{"pre" + plain[1], plain[1], "post" + plain[1]}
	case v == "t" || v == "tst":
		names = []string{"pretest", "test", "posttest"}
	case slices.Contains([]string{"install", "i", "ci", "add"}, v):
		names = []string{"preinstall", "install", "postinstall", "prepare"}
	case v == "publish" || v == "pack":
		names = []string{"prepublishOnly", "prepack", "prepare", "postpack"}
	default: // "npm test", "yarn build"
		names = []string{"pre" + v, v, "post" + v}
	}
	dir := w.cwd
	for {
		if st, err := os.Stat(dir + "/package.json"); err == nil && st.Mode().IsRegular() {
			break
		}
		up := path.Dir(dir)
		if up == dir || !filepath.IsAbs(filepath.FromSlash(dir)) {
			return
		}
		dir = up
	}
	text, ok := w.source(dir + "/package.json")
	var pkg struct {
		Scripts map[string]string `json:"scripts"`
	}
	if !ok || json.Unmarshal([]byte(text), &pkg) != nil {
		return
	}
	defer func(within, cwd string) { w.within, w.cwd = within, cwd }(w.within, w.cwd)
	w.cwd = dir
	for _, n := range names {
		k := dir + "/package.json " + n
		if s := pkg.Scripts[n]; s != "" && !w.looked[k] {
			if w.looked == nil {
				w.looked = map[string]bool{}
			}
			w.looked[k] = true
			w.within = "package.json, " + n
			w.apart(p, s, nil, depth, false)
		}
	}
}
