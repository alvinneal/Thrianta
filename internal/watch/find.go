package watch

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// A search can name a secret without its name: find ~ -name '*credentials'.
// This file works out which of the known secrets it would find, and puts them
// where another program gets them.
// ponytail: knows the usual tests of find, and takes an answer that it cannot
// work out for "found". Parentheses and -prune are not followed.

const maxFound = 3 // that are passed on; more give no better question

// finds returns the secrets that a search would find.
func (w *planned) finds(argv []string) (out []string) {
	i := 1
	for i < len(argv) && slices.Contains([]string{"-H", "-L", "-P", "-E", "-X", "-d", "-s", "-x"}, argv[i]) {
		i++
	}
	var roots []string
	for ; i < len(argv) && !strings.HasPrefix(argv[i], "-") && argv[i] != "(" && argv[i] != "!"; i++ {
		roots = append(roots, w.abs(argv[i]))
	}
	if len(roots) == 0 {
		roots = []string{w.cwd}
	}
	for _, s := range secretFiles {
		for _, r := range roots {
			f := w.home + "/" + s
			inside := w.home != "" && (r == "/" || f == r || strings.HasPrefix(f, r+"/"))
			if !inside { // a copy of the home folder can be anywhere, if it asks for this very name
				f = strings.TrimRight(r, "/") + "/" + path.Base(s)
				at := slices.Index(argv, path.Base(s))
				inside = at > i && strings.HasSuffix(argv[at-1], "name") && secretIn(f) != nil
			}
			if inside && selects(argv[i:], f) && !slices.Contains(out, f) {
				out = append(out, f)
			}
		}
	}
	return out
}

// selects reports whether one of the alternatives of the tests fits the file.
func selects(tests []string, f string) bool {
	fits, not := true, false
	for i := 0; i < len(tests); i++ {
		t, v := tests[i], ""
		if i+1 < len(tests) {
			v = tests[i+1]
		}
		ok := true
		switch t {
		case "!", "-not":
			not = !not
			continue
		case "-o", "-or", ",":
			if fits {
				return true
			}
			fits, not = true, false
			continue
		case "-exec", "-execdir", "-ok", "-okdir":
			for i < len(tests) && tests[i] != ";" && tests[i] != "+" {
				i++
			}
			continue
		case "-name", "-iname":
			ok = wild(v, path.Base(f), t == "-iname")
		case "-path", "-ipath", "-wholename", "-iwholename":
			// The path begins as the folder was written, for example with "./".
			ok = wild(v, f, t[1] == 'i') || !strings.HasPrefix(v, "*") && !strings.HasPrefix(v, "/")
		case "-regex", "-iregex":
			re, err := regexp.Compile("(?i)^(?:" + v + ")$")
			ok = err != nil || strings.Contains(v, `\(`) || strings.Contains(v, `\|`) || re.MatchString(f)
		case "-type":
			ok = strings.Contains(v, "f")
		default: // it says nothing about the name
			if findTests[t] && t != "-empty" {
				i++
			}
			not = not && (t == "(" || t == "-a" || t == "-and")
			continue
		}
		i++
		fits = fits && ok != not
		not = false
	}
	return fits
}

// wild is like path.Match, but "*" also stands for "/", as it does for find.
func wild(pattern, s string, fold bool) bool {
	if fold {
		pattern, s = strings.ToLower(pattern), strings.ToLower(s)
	}
	flat := strings.NewReplacer("/", "\x01", "[!", "[^")
	ok, err := path.Match(flat.Replace(pattern), strings.ReplaceAll(s, "/", "\x01"))
	return ok || err != nil
}

// filters keeps the names that a grep in the pipe lets through.
func filters(argv, names []string) []string {
	fold, invert, pattern := "", false, ""
	for _, a := range argv[1:] {
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") {
			if strings.Contains(a, "i") {
				fold = "(?i)"
			}
			invert = invert || strings.Contains(a, "v")
		} else if !strings.HasPrefix(a, "-") {
			pattern = a
			break
		}
	}
	re, err := regexp.Compile(fold + pattern)
	if err != nil || strings.Contains(pattern, `\|`) {
		return names
	}
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return re.MatchString(n) == invert })
}

// given puts found secrets into the arguments of a program that reads or sends
// files: for a mark such as {}, or at the end.
func given(argv, found []string, mark string) []string {
	if len(found) == 0 || !slices.ContainsFunc(argv, func(a string) bool {
		n := path.Base(a)
		return viewers[n] || senders[n] || shells[n] || interpreter[baseName(n)]
	}) {
		return argv
	}
	found = found[:min(len(found), maxFound)]
	if mark == "" {
		return append(slices.Clone(argv), found...)
	}
	var out []string
	for _, a := range argv {
		if !strings.Contains(a, mark) {
			out = append(out, a)
			continue
		}
		for _, f := range found {
			out = append(out, strings.ReplaceAll(a, mark, f))
			if a != mark { // program text: once is enough
				break
			}
		}
	}
	return out
}

// parameters gives a shell what it was started with: sh -c 'cat "$1"' _ {}
func (w *planned) parameters(found []string) (undo func()) {
	if len(found) == 0 {
		return func() {}
	}
	old := map[string][]string{}
	for _, n := range []string{"0", "1", "@", "*"} {
		old[n] = w.vars[n]
		w.vars[n] = found[:1]
	}
	return func() {
		for n, v := range old {
			if w.vars[n] = v; v == nil {
				delete(w.vars, n)
			}
		}
	}
}

// found judges the program that find starts.
func (w *planned) found(argv, found []string, up *proc, depth int) ([]*proc, error) {
	defer w.parameters(found)()
	return w.program(&command{}, given(argv, found, "{}"), up, depth+1)
}
