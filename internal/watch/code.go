package watch

import (
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
)

// What a program in Python, JavaScript, Ruby, Perl or PHP would do is judged
// before it starts, by the same rules as a command: what it gives to a shell,
// deletes, writes and sends, and whether it runs text that is hidden or comes
// from the internet.
// ponytail: it follows simple variables, in the order of the text, and no
// functions or objects. Who wants to hide something from it can; the sandbox is
// for that. A real parser for each language would find more.

const (
	maxCode  = 4 << 20 // of one command, with all that is imported
	maxWork  = 1 << 20 // words looked at
	unknown  = "$unknown"
	shellRE_ = `(?:^|[/ ])(?:ba|z|da|k)?sh$|^cmd(?:\.exe)?$|powershell`
)

var (
	last = func(names string) *regexp.Regexp { return regexp.MustCompile(`(?:^|\.)(?:` + names + `)$`) }

	startsRE = map[string]*regexp.Regexp{
		"py":  regexp.MustCompile(`(?:^|\.)(?:os\.)?(?:system|popen)$|(?:^|\.)subprocess\.(?:run|call|Popen|check_output|check_call|getoutput|getstatusoutput)$|(?:^|\.)create_subprocess_(?:shell|exec)$|^os\.(?:exec|spawn|posix_spawn)[lvpe]*$`),
		"js":  last(`exec|execSync|spawn|spawnSync|execFile|execFileSync|execa|execaSync|execaCommand`),
		"rb":  regexp.MustCompile(`^(?:Kernel\.)?(?:system|exec|spawn)$|^IO\.popen$|^Open3\.\w+$`),
		"pl":  regexp.MustCompile(`^(?:system|exec)$`),
		"php": regexp.MustCompile(`^(?:system|exec|shell_exec|passthru|popen|proc_open)$`),
	}
	evalRE = map[string]*regexp.Regexp{
		"py":  regexp.MustCompile(`^(?:builtins\.|__builtins__\.)?(?:eval|exec)$|^(?:pickle|cPickle|dill|marshal|jsonpickle)\.(?:loads?|decode)$|^yaml\.(?:unsafe_load|full_load)$`),
		"js":  regexp.MustCompile(`^(?:globalThis\.|global\.|window\.)?(?:eval|Function)$|(?:^|\.)(?:runInThisContext|runInNewContext|runInContext|_compile)$|^vm\.Script$`),
		"rb":  regexp.MustCompile(`(?:^|\.)(?:eval|instance_eval|class_eval)$|^Marshal\.load$`),
		"pl":  regexp.MustCompile(`^eval$`),
		"php": regexp.MustCompile(`^(?:eval|assert|create_function|unserialize)$`),
	}
	decodesRE = regexp.MustCompile(`(?:^|\.)(?:b64decode|b32decode|b16decode|b85decode|a85decode|urlsafe_b64decode|standard_b64decode|decodebytes|unhexlify|a2b_\w+|fromhex|atob|decode64|urlsafe_decode64|strict_decode64|decode_base64|base64_decode|hex2bin|str_rot13|gzinflate|gzuncompress|inflateSync|gunzipSync)$|^(?:zlib|gzip|lzma|bz2)\.decompress$|^codecs\.decode$|^marshal\.loads$`)
	fetchesRE = regexp.MustCompile(`(?:^|\.)urlopen$|^(?:requests|httpx|aiohttp|axios|got|https?|needle|superagent|session)(?:\.(?:get|post|request|Session))$|^(?:fetch|axios|got)$|^Net\.HTTP|^URI\.open$|^HTTParty\.|^LWP\.|^curl_exec$|(?:^|\.)urlretrieve$`)
	sendsRE   = regexp.MustCompile(`(?:^|\.)urlopen$|(?:^|\.)urllib\.request\.Request$|^(?:requests|httpx|axios|got|needle|superagent|session)\.(?:post|put|patch|get|request)$|^(?:fetch|axios|got)$|(?:^|\.)(?:sendall|sendto|sendBeacon)$|^Net\.HTTP\.post\w*$|^HTTParty\.\w+$|^(?:sock|socket|s|client|conn|ws|req|request)\.(?:send|write|end|request|connect)$`)
	allVarsRE = regexp.MustCompile(`^(?:os\.environ(?:\.(?:copy|items|values))?|process\.env|ENV|ENV\.to_h|\$_ENV|getenv)$`)
	homeRE    = regexp.MustCompile(`(?:^|\.)(?:homedir|home)$|^Dir\.home$`)
	// These give back what they got, or put it together.
	sameRE    = regexp.MustCompile(`(?:^|\.)(?:join|Path|PosixPath|expanduser|expand_path|resolve|normalize|abspath|realpath|absolute|str|String|fspath|as_posix|toString|strip|trim|encode|decode|read|text|content|body|json|Buffer\.from|bytes|bytearray|compile|raw|split|read_text|read_bytes|readFileSync|readFile|shlex\.split|quote)$|^(?:await|new|return|b|f|r)$`)
	removesRE = regexp.MustCompile(`(?:^|\.)(?:rmtree|rm_rf|rm_r|rimraf|rimrafSync|remove_entry_secure|remove_dir_all|emptyDirSync|removeSync)$|^(?:rimraf|del|deleteSync)$`)
	removeRE  = regexp.MustCompile(`^os\.(?:remove|unlink|removedirs)$|(?:^|\.)(?:unlinkSync|unlink|rmSync|rmdirSync|rm|rmdir)$|^(?:File\.delete|FileUtils\.rm)$|^unlink$`)
	writesRE  = regexp.MustCompile(`(?:^|\.)(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|outputFile|outputFileSync)$|^(?:File|IO)\.write$|^file_put_contents$|^Bun\.write$`)
	copiesRE  = regexp.MustCompile(`^shutil\.(?:copy|copy2|copyfile|move)$|^os\.(?:rename|replace|symlink|link)$|(?:^|\.)(?:copyFile|copyFileSync|renameSync|symlinkSync|cpSync)$|^FileUtils\.(?:cp|mv|ln_s)$|(?:^|\.)urlretrieve$`)
	modeRE    = regexp.MustCompile(`^[rbt+]*[wax][bt+]*$|^r[bt]*\+[bt]*$|^>`)
	readsRE   = regexp.MustCompile(`(?i)read|open|load|copy|file|stream|path|join|slurp`)
	shellRE   = regexp.MustCompile(shellRE_)
	connectRE = regexp.MustCompile(`^socket\.(?:socket|create_connection)$|(?:^|\.)(?:net|tls)\.(?:connect|createConnection|Socket)$|^TCPSocket\.(?:new|open)$|^(?:fsockopen|IO\.Socket\.INET)`)
	joinsRE   = regexp.MustCompile(`^(?:os\.dup2|pty\.spawn)$|(?:^|\.)std(?:in|out)$|^(?:STDIN|STDOUT|STDERR)`)
)

// kind is what a function does, a bit for each.
type kind uint16

const (
	starts kind = 1 << iota
	evals
	decodes
	fetches
	sends
	allVars
	isHome
	same
	removesAll
	removes
	writes
	copies
	connects
	joins
)

func (r *reader) kind(n string) kind {
	k, ok := r.kinds[n]
	if ok || len(n) > 100 {
		return k
	}
	for i, re := range []*regexp.Regexp{startsRE[r.lang], evalRE[r.lang], decodesRE, fetchesRE, sendsRE, allVarsRE, homeRE, sameRE, removesRE, removeRE, writesRE, copiesRE, connectRE, joinsRE} {
		if re.MatchString(n) {
			k |= 1 << i
		}
	}
	r.w.worked += 20
	r.kinds[n] = k
	return k
}

func (r *reader) does(n string, k kind) bool { return r.kind(n)&k != 0 }

// value is what can be known about an expression.
type value struct {
	parts            []string // its arguments or the members of a list
	hidden, download bool     // it was decoded, or comes from the internet
	env              bool     // all environment variables, where keys are often kept
}

func (v value) text() string { return strings.Join(v.parts, "") }

func (v value) sure() bool { return v.text() != "" && !strings.Contains(v.text(), unknown) }

func (v *value) mark(x value) {
	v.hidden, v.download, v.env = v.hidden || x.hidden, v.download || x.download, v.env || x.env
}

// reader is about one program.
type reader struct {
	w     *planned
	p     *proc
	lang  string
	depth int
	t     []token
	vars  map[string]value
	alias map[string]string // from subprocess import run: run is subprocess.run
	child bool              // JavaScript: it can start programs
	kinds map[string]kind
}

// code judges the text of a program. dir is the folder of its own modules.
func (w *planned) code(p *proc, text, lang, dir string, depth int) {
	if lang == "" || depth > maxNesting || w.coded+len(text) > maxCode {
		return
	}
	w.coded += len(text)
	r := &reader{w: w, p: p, lang: lang, depth: depth, t: lex(text, lang), vars: map[string]value{}, alias: map[string]string{}, kinds: map[string]kind{}}
	r.child = strings.Contains(text, "child_process") || strings.Contains(text, "execa") || strings.Contains(text, "Bun.spawn")
	connected, shell, joined := false, false, false
	for i, t := range r.t {
		if w.worked > maxWork {
			break
		}
		if t.kind == 'a' {
			n := r.name(t.text)
			connected, joined = connected || r.does(n, connects), joined || r.does(n, joins)
		}
		shell = shell || t.kind == 's' && shellRE.MatchString(t.text)
		r.module(i, dir)
		r.assign(i)
		r.call(i)
	}
	if connected && shell && joined {
		w.say(p, High, "remote-control", "connects a shell to another computer", "whoever is there can do everything on this one that you can")
	}
}

func (r *reader) at(i int) token {
	if i < 0 || i >= len(r.t) {
		return token{}
	}
	return r.t[i]
}

func (r *reader) is(i int, sign string) bool { t := r.at(i); return t.kind == 0 && t.text == sign }

// name puts the full name for one that was imported.
func (r *reader) name(n string) string {
	first, rest, more := strings.Cut(n, ".")
	if a, ok := r.alias[first]; ok && first != "" {
		if more {
			return a + "." + rest
		}
		return a
	}
	return n
}

// module follows imports: the names they give, and files of the same program.
func (r *reader) module(i int, dir string) {
	t := r.at(i)
	if t.kind != 'a' {
		return
	}
	file := func(m string) {
		if dir == "" {
			return
		}
		for _, end := range []string{"", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", "/__init__.py", "/index.js"} {
			f := path.Join(dir, m) + end
			if st, err := os.Stat(f); r.w.made[f] != "" || err == nil && st.Mode().IsRegular() {
				r.w.inside(r.p, f, map[string]string{"py": "python", "js": "node", "rb": "ruby", "pl": "perl", "php": "php"}[r.lang], nil, r.depth+1)
				return
			}
		}
	}
	switch {
	case r.lang == "py" && t.text == "from" && r.at(i+1).kind == 'a' && r.at(i+2).text == "import":
		m := r.at(i + 1).text
		file(strings.ReplaceAll(strings.Trim(m, "."), ".", "/"))
		for j := i + 3; j < len(r.t) && !(r.is(j, "\n") && !r.is(i+3, "(")) && !r.is(j, ")") && !r.is(j, ";"); j++ {
			if x := r.at(j); x.kind == 'a' && x.text != "as" {
				if r.at(j-1).text == "as" {
					r.alias[x.text] = m + "." + r.at(j-2).text
				} else {
					r.alias[x.text] = m + "." + x.text
				}
			}
		}
	case r.lang == "py" && t.text == "import" && (i == 0 || r.at(i-1).kind == 0 && r.at(i-1).text != "."):
		for j := i + 1; r.at(j).kind == 'a'; j++ {
			m := r.at(j).text
			file(strings.ReplaceAll(m, ".", "/"))
			if r.at(j+1).text == "as" {
				r.alias[r.at(j+2).text] = m
				j += 2
			}
			if j++; !r.is(j, ",") {
				break
			}
		}
	case r.lang == "js" && (t.text == "require" || t.text == "import" || t.text == "from"):
		x := r.at(i + 1)
		if r.is(i+1, "(") {
			x = r.at(i + 2)
		}
		if x.kind == 's' && strings.HasPrefix(x.text, ".") {
			file(x.text)
		}
		// const {exec: run} = require("child_process"), import {exec as run} from …
		j := i - 1
		if t.text == "require" {
			for r.is(j, "=") {
				j--
			}
		}
		if x.kind == 's' && r.is(j, "}") {
			for ; j > 0 && !r.is(j, "{"); j-- {
				r.w.worked++
				if (r.is(j, ":") || r.at(j).text == "as") && r.at(j-1).kind == 'a' && r.at(j+1).kind == 'a' {
					r.alias[r.at(j+1).text] = r.at(j - 1).text
				}
			}
		}
	case r.lang == "rb" && t.text == "require_relative" || r.lang == "php" && (t.text == "require" || t.text == "include"):
		for j := i + 1; j <= i+2; j++ {
			if x := r.at(j); x.kind == 's' {
				file(x.text)
			}
		}
	}
}

// end returns where an expression ends that starts at i.
func (r *reader) end(i int, comma bool) int {
	depth := 0
	for ; i < len(r.t); i++ {
		if r.w.worked++; r.w.worked > maxWork {
			return i // code stops too
		}
		t := r.t[i]
		if t.kind != 0 {
			continue
		}
		switch t.text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth--; depth < 0 {
				return i
			}
		case ";":
			if depth == 0 {
				return i
			}
		case ",":
			if depth == 0 && comma {
				return i
			}
		case "\n":
			next, before := r.at(i+1), r.at(i-1)
			if depth == 0 && !strings.HasPrefix(next.text, ".") && !(before.kind == 0 && strings.Contains("=+,.(", before.text) && before.text != "") && !r.is(i+1, "+") && !r.is(i+1, "\n") {
				return i
			}
		}
	}
	return i
}

// assign notes what a variable has: x = …, x += …, with … as x.
func (r *reader) assign(i int) {
	t := r.at(i)
	if t.kind != 'a' {
		return
	}
	if r.lang == "js" && r.at(i+2).text == "require" && r.at(i+4).kind == 's' && !strings.HasPrefix(r.at(i+6).text, ".") {
		return // a module
	}
	if r.is(i+1, "=") || r.is(i+1, ":=") || r.is(i+1, "+=") {
		v := r.eval(i+2, r.end(i+2, true))
		if r.is(i+1, "+=") {
			old := r.vars[t.text]
			v.parts = append(slices.Clone(old.parts), v.parts...)
			v.mark(old)
		}
		n := len(v.parts)
		for _, p := range v.parts {
			n += len(p)
		}
		if r.w.worked += n / 16; n > 64<<10 {
			v.parts = []string{unknown}
		}
		r.vars[t.text] = v
	}
	if t.text == "as" && r.lang == "py" && r.at(i+1).kind == 'a' {
		j := i
		for j > 0 && !r.is(j-1, "\n") && !r.is(j-1, ";") {
			r.w.worked++
			j--
		}
		if r.at(j).text == "with" || r.at(j+1).text == "with" {
			r.vars[r.at(i+1).text] = r.eval(j, i)
		}
	}
	// fetch(u).then(r => r.text()).then(code => eval(code))
	if n := r.name(t.text); r.lang == "js" && r.does(n, fetches) && r.is(i+1, "(") {
		for j, end := i, r.end(i, false); j < end; j++ {
			r.w.worked++
			if r.is(j, "=>") || r.at(j).text == "function" {
				from, to := j-1, j
				if r.at(j).text == "function" {
					from, to = j+1, r.end(j+2, false)
				} else if r.is(j-1, ")") {
					for from > i && !r.is(from, "(") {
						from--
					}
				}
				for ; from < to; from++ {
					if x := r.at(from); x.kind == 'a' {
						r.vars[x.text] = value{download: true}
					}
				}
			}
		}
	}
}

// eval works out an expression as far as it is simple.
func (r *reader) eval(i, end int) (v value) {
	if r.w.worked += end - i; r.w.worked > maxWork || i >= end {
		return v
	}
	add := func(s string) {
		if len(v.parts) == 0 {
			v.parts = []string{""}
		}
		v.parts[len(v.parts)-1] += s
		r.w.worked += len(v.parts[len(v.parts)-1]) / 32
	}
	for ; i < end && r.w.worked <= maxWork; i++ {
		t := r.t[i]
		switch {
		case t.kind == 's' || t.kind == 'c':
			add(r.fill(t.text, &v))
		case t.kind == 'a':
			n := r.name(t.text)
			x, ok := r.vars[t.text]
			if !ok { // x.read(), x.text
				first, _, more := strings.Cut(t.text, ".")
				if y, known := r.vars[first]; more && known {
					v.mark(y)
					if r.does(n, same) {
						x, ok = y, true
					}
				}
			}
			switch {
			case r.lang == "js" && n == "require" && r.at(i+2).kind == 's':
				i += 3 // the name of a module is no part of a text
			case ok:
				v.mark(x)
				if len(x.parts) == 0 {
					add(unknown)
				} else {
					add(x.parts[0])
					v.parts = append(v.parts, x.parts[1:]...)
					r.w.worked += len(x.parts)
				}
			case r.does(n, isHome) || n == "process.env.HOME" || n == "$HOME":
				add(r.w.home)
				if r.is(i+1, "(") {
					i = r.end(i+2, false)
				}
			case n == "os.environ" && r.is(i+1, "[") && r.at(i+2).text == "HOME", (n == "os.environ.get" || n == "os.getenv" || n == "ENV.fetch") && r.at(i+2).text == "HOME":
				add(r.w.home)
				i = r.end(i+2, false)
			case r.does(n, allVars) && !r.is(i+1, "["):
				if n != "getenv" || r.is(i+2, ")") {
					v.env = true
				}
				add(unknown)
			case r.does(n, same):
			default:
				v.hidden = v.hidden || r.does(n, decodes)
				v.download = v.download || r.does(n, fetches)
				if n == "Buffer.from" || n == ".toString" {
					continue
				}
				add(unknown)
				if r.is(i+1, "(") { // its arguments say where it comes from, not what it is
					to := min(end, r.end(i+2, false))
					x := r.eval(i+2, to)
					v.mark(x)
					i = to
				}
			}
			if n == "Buffer.from" && slices.ContainsFunc(r.t[i:min(end, r.end(i+2, false))], func(x token) bool { return x.kind == 's' && (x.text == "base64" || x.text == "hex") }) {
				v.hidden = true
			}
		case t.text == "," || t.text == "/" && r.lang == "py":
			if v.parts = append(v.parts, ""); t.text == "/" {
				v.parts[len(v.parts)-1] = "/"
			}
		case t.text == "*" || t.text == "%" || t.text == "?":
			add(unknown)
		}
	}
	return v
}

// fill puts known variables into a text.
func (r *reader) fill(s string, v *value) string {
	for strings.Contains(s, hole) {
		before, rest, _ := strings.Cut(s, hole)
		n, after, _ := strings.Cut(rest, holeEnd)
		x, ok := r.vars[n]
		v.mark(x)
		t := unknown
		if ok && len(x.parts) == 1 {
			t = strings.ReplaceAll(x.parts[0], hole, "")
		} else if n == "Path.home()" || n == "os.homedir()" || n == "homedir()" || n == "process.env.HOME" || n == "Dir.home" || strings.Contains(n, "expanduser(") {
			t = r.w.home
		}
		s = before + t + after
	}
	return s
}

// file makes a path of the parts of an expression, or "" if it is not known.
func (r *reader) file(v value) string {
	if !v.sure() {
		return ""
	}
	f := path.Join(v.parts...)
	if f == "~" || strings.HasPrefix(f, "~/") {
		f = r.w.home + f[1:]
	}
	if strings.Contains(f, "://") || strings.ContainsAny(f, "\n\x00$*") { // of the shell around it, or a pattern
		return ""
	}
	return r.w.abs(f)
}

func quoteShell(s string) string {
	if strings.Contains(s, unknown) {
		return `"` + strings.NewReplacer(`"`, `\"`, "`", "\\`", `\`, `\\`).Replace(s) + `"`
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (r *reader) shell(text string) {
	if strings.TrimSpace(strings.ReplaceAll(text, unknown, "")) != "" {
		r.w.apart(r.p, text, nil, r.depth, false)
	}
}

// call judges one use of a function.
func (r *reader) call(i int) {
	t := r.at(i)
	w := r.w
	if t.kind == 'c' {
		var v value
		r.shell(r.fill(t.text, &v))
		return
	}
	if t.kind != 'a' || r.at(i-1).text == "def" || r.at(i-1).text == "function" {
		return
	}
	n := r.name(t.text)
	from := i + 1
	if r.is(from, "(") {
		from++
	} else if x := r.at(from); !((r.lang == "rb" || r.lang == "pl" || r.lang == "php") && (x.kind == 's' || x.kind == 'a')) {
		return
	}
	var args []value
	var lists []bool
	for j, end := from, r.end(from, false); j < end && len(args) < 8; {
		e := r.end(j, true)
		args, lists = append(args, r.eval(j, min(e, end))), append(lists, r.is(j, "["))
		j = e + 1
	}
	if len(args) == 0 {
		args, lists = []value{{}}, []bool{false}
	}
	first, any := args[0], value{}
	for _, a := range args {
		any.mark(a)
	}

	begins := r.does(n, starts) && (r.lang != "js" || r.child)
	switch {
	case begins && len(first.parts) > 0:
		argv := first.parts
		many := lists[0] || strings.HasPrefix(n, "os.exec") || strings.HasPrefix(n, "os.spawn") || strings.HasSuffix(n, "subprocess_exec")
		if len(args) > 1 && (lists[1] || many && !lists[0] || (r.lang == "rb" || r.lang == "pl") && len(args[1].parts) > 0) {
			argv, many = slices.Clone(argv), true
			for _, a := range args[1:] {
				argv = append(argv, a.parts...)
			}
		}
		if text := first.text(); !many {
			r.shell(text)
		} else {
			var words []string
			for _, a := range argv {
				words = append(words, quoteShell(a))
			}
			r.shell(strings.Join(words, " "))
		}
		r.foreign(first, "gives a shell")
	case r.does(n, evals):
		r.foreign(first, "runs")
		if first.sure() && r.depth < 5 && (strings.HasSuffix(n, "eval") || strings.HasSuffix(n, "exec") || n == "Function") {
			w.code(r.p, first.text(), r.lang, "", r.depth+1)
		} else if !first.sure() && !first.hidden && !first.download && len(first.parts) > 0 {
			w.say(r.p, Low, "runs-text", "runs a text as a program ("+quote(n)+")", "whoever writes that text decides what happens")
		}
	}

	switch f := r.file(first); {
	case r.does(n, removesAll|removes):
		if f != "" && n != "del" {
			words := []string{"rm", f}
			if j := min(len(r.t), r.end(from, false)); r.does(n, removesAll) || slices.ContainsFunc(r.t[from:max(from, j)], func(x token) bool { return x.text == "recursive" }) {
				words = []string{"rm", "-rf", f}
			}
			words[len(words)-1] = quoteShell(f)
			r.shell(strings.Join(words, " "))
		}
	case r.does(n, writes) && f != "":
		r.writes(f, any.download)
	case r.does(n, copies) && len(args) > 1:
		if to := r.file(args[1]); to != "" {
			r.writes(to, strings.HasSuffix(n, "urlretrieve"))
		}
		r.secret(f)
	case (n == "open" || n == "File.open" || n == "fopen" || n == "io.open" || n == "codecs.open") && f != "":
		changes := false
		for _, a := range args[1:] {
			changes = changes || modeRE.MatchString(a.text())
		}
		if r.lang == "pl" && len(args) > 2 && changes {
			f = r.file(args[2])
		}
		if !changes {
			r.secret(f)
		} else if f != "" { // open("x", "wb").write(requests.get(u).content)
			r.writes(f, r.eval(from, r.end(i, false)).download)
		}
	case t.text == ".write_text" || t.text == ".write_bytes" || t.text == ".open" || strings.HasSuffix(n, ".write_text") || strings.HasSuffix(n, ".write_bytes"):
		if !strings.HasSuffix(n, "open") || modeRE.MatchString(first.text()) {
			if f := r.receiver(i); f != "" {
				r.writes(f, any.download)
			}
		}
	case strings.HasSuffix(n, ".read_text") || strings.HasSuffix(n, ".read_bytes"):
		r.secret(r.receiver(i))
	case f != "" && !begins && readsRE.MatchString(n):
		r.secret(f)
	}

	if any.env && r.does(n, sends) {
		w.say(r.p, High, "sends-secret", "sends all environment variables to another computer", "keys and passwords are often in them")
	}
}

// receiver is the file before ".write_text(…)".
func (r *reader) receiver(i int) string {
	if n := r.at(i).text; !strings.HasPrefix(n, ".") {
		v, ok := r.vars[n[:strings.LastIndex(n, ".")]]
		if !ok {
			return ""
		}
		return r.file(v)
	}
	depth, j := 0, i-1
	for ; j >= 0; j-- {
		r.w.worked++
		if r.is(j, ")") {
			depth++
		} else if r.is(j, "(") {
			depth--
		}
		if depth < 0 || depth == 0 && (r.is(j, "\n") || r.is(j, ";") || r.is(j, "=")) {
			break
		}
	}
	return r.file(r.eval(j+1, i))
}

func (r *reader) writes(f string, download bool) {
	if r.w.writes(r.w.start("tee"), f); download {
		r.w.fetched(f)
	}
}

func (r *reader) secret(f string) {
	if f != "" && !r.w.temp(f) {
		if s := secretIn(f); s != nil {
			r.w.b.secret(r.p, s, quote(f), r.w.say)
		}
	}
}

// foreign asks about text that nobody could read before.
func (r *reader) foreign(v value, what string) {
	if v.hidden {
		r.w.say(r.p, High, "hidden-command", what+" a text that is hidden in the program", "it was made unreadable, so nobody can see what it does")
	}
	if v.download {
		r.w.say(r.p, High, "runs-download", what+" a text from the internet", "whoever controls that site can do everything on this computer that you can")
	}
}
