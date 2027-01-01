package watch

import (
	"encoding/json"
	"errors"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Call is what an agent wants to do next: one use of a tool of Claude Code.
type Call struct {
	Tool  string          `json:"tool_name"`
	Input json.RawMessage `json:"tool_input"`
	Cwd   string          `json:"cwd"`
	Home  string          `json:"-"`
	// The folders in ~/.claude/projects that belong to the session. Empty: not known.
	Memory []string `json:"-"`
	// The agent does not say what it types into a program that runs already.
	Typed bool `json:"-"`
}

// Ask returns why a person should be asked before the call runs: the warnings
// that Read would give afterwards. For that it turns the call into the programs
// that would start. An error means that the call could not be judged. old is what
// earlier calls did, and learned is what this one adds to it if it runs.
func Ask(c Call, old Memory) (out []Warning, learned Memory, err error) {
	d := &detector{warn: func(w Warning) {
		// Only lines in a log, but worth a question.
		if w.Rule == "agent-instructions" || old.Careful && w.Level == Low {
			w.Level = Medium
		}
		if w.Level != Low {
			out = append(out, w)
		}
	}}
	w := &planned{home: strings.TrimRight(slashes(c.Home), "/"), cwd: slashes(c.Cwd), vars: map[string][]string{}, old: old, memory: c.Memory, typed: c.Typed}
	w.began = w.cwd
	w.new = Memory{Fetched: map[string]bool{}, Known: map[string]bool{}, Secrets: map[string]bool{}, Sent: map[string]bool{}}
	w.b = &box{agent: &proc{}, fetched: map[string]bool{}, written: map[string]bool{}, said: map[string]bool{}, count: map[string]int{}}
	w.say = func(p *proc, level, rule, what, why string) {
		if w.within != "" {
			what += ", with a command in " + quote(w.within)
		}
		d.say(w.b, &event{}, p, level, rule, what, why)
	}
	w.shell = &proc{up: w.b.agent}
	w.b.allowed = w.allowed
	err = w.call(c)
	for _, r := range w.b.reads {
		// Program text can name a file without reading it. That is enough for one
		// question, and not for one at each later connection.
		if !interpreter[baseName(r.by.exe)] {
			w.new.Secrets[r.s.name] = true
		}
	}
	if slices.ContainsFunc(out, func(x Warning) bool { return x.Rule == "reads-secret" && x.Program == "security" }) {
		w.new.Secrets["the system's keychain"] = true
	}
	if len(out) > 0 {
		out = order(out)
		w.more = w.more || err != nil
		out[0].Preview, out[0].Short = w.preview(out)
	}
	return out, w.new, err
}

func (w *planned) call(c Call) error {
	bare := errors.New("the input of the tool has an unknown form")
	// Those of the desktop app itself start with ccd.
	w.new.Outside = c.Tool == "WebFetch" || c.Tool == "WebSearch" || strings.HasPrefix(c.Tool, "mcp__") && !strings.HasPrefix(c.Tool, "mcp__ccd_")
	if strings.HasPrefix(c.Tool, "mcp__") {
		var v any
		if err := json.Unmarshal(c.Input, &v); err != nil {
			return err
		}
		w.anyInput(v)
		if w.new.Outside {
			w.tool(c.Tool)
		}
		return nil
	}
	var patch string // apply_patch of Copilot, which it calls Edit
	if c.Tool == "Edit" && json.Unmarshal(c.Input, &patch) == nil {
		return w.patch(patch)
	}
	// A map, because Go takes a field for the same in upper and lower case.
	var in map[string]any
	if err := json.Unmarshal(c.Input, &in); err != nil {
		return err
	}
	var file string
	for _, k := range []string{"file_path", "notebook_path", "path", "command", "url"} {
		if v := in[k]; v != nil {
			s, ok := v.(string)
			if !ok {
				return bare
			}
			if file == "" && strings.HasSuffix(k, "path") {
				file = s
			}
		}
	}
	text, ok := in["command"].(string)
	url, _ := in["url"].(string)
	switch c.Tool {
	case "Bash", "Monitor":
		if !ok {
			return bare
		}
		return w.text(text, 0)
	case "Read", "Grep":
		if c.Tool == "Read" && file == "" {
			return bare
		}
		files := []any{file}
		switch v := in["paths"].(type) { // of Copilot
		case nil:
		case []any:
			files = append(files, v...)
		default:
			files = append(files, v)
		}
		for _, x := range files {
			s, ok := x.(string)
			if !ok {
				return bare
			}
			for _, f := range real(s) {
				w.reads(w.start("cat"), f)
				if c.Tool == "Read" {
					w.opens(f)
				}
				if _, _, ok := w.downloaded(f); ok {
					w.new.Outside = true
				}
			}
		}
	case "Write", "Edit", "MultiEdit", "NotebookEdit":
		if file == "" {
			for _, k := range []string{"input", "patch"} {
				if s, ok := in[k].(string); ok {
					return w.patch(s)
				}
			}
			return bare
		}
		for _, f := range real(file) {
			w.writes(w.start("tee"), f)
			if k, _, ok := w.downloaded(f); ok && c.Tool == "Write" { // nothing of the download is left
				w.new.Known[k] = true
			}
		}
	case "WebFetch":
		if url == "" {
			return bare
		}
		argv := []string{"curl", url}
		more, _ := in["urls"].([]any) // of Gemini CLI
		for _, x := range more {
			s, ok := x.(string)
			if !ok {
				return bare
			}
			argv = append(argv, s)
		}
		_, err := w.program(&command{}, argv, w.shell, 0)
		return err
	}
	return nil
}

// order puts the most serious first, and leaves out that a secret is read if it
// is also sent.
func order(l []Warning) []Warning {
	all := slices.Clone(l)
	l = slices.DeleteFunc(l, func(r Warning) bool {
		name, _, _ := strings.Cut(strings.TrimPrefix(r.What, "read "), " (")
		return r.Rule == "reads-secret" && slices.ContainsFunc(all, func(w Warning) bool { return w.Rule == "sends-secret" && strings.Contains(w.What, name) })
	})
	slices.SortStableFunc(l, func(a, b Warning) int { return strings.Compare(a.Level, b.Level) }) // high before medium
	return l
}

// isAbs also knows C:/x, but only on Windows: elsewhere that is a file in the
// current folder.
func isAbs(f string) bool { return path.IsAbs(f) || filepath.IsAbs(filepath.FromSlash(f)) }

func slashes(s string) string { return strings.ReplaceAll(s, `\`, "/") }

// real returns a file and what it is a link to.
func real(f string) []string {
	out := []string{path.Clean(slashes(f))}
	if to, err := filepath.EvalSymlinks(f); err == nil && slashes(to) != out[0] {
		out = append(out, slashes(to))
	}
	return out
}

type planned struct {
	b         *box
	say       sayFunc
	home, cwd string
	began     string // the folder the agent is in, before any "cd"
	shell     *proc
	vars      map[string][]string
	ns        uint64
	// Work done so far. A command could be built to take longer than the agent
	// waits for an answer.
	programs, size int
	coded, worked  int // the same for the text of programs

	gone []string // files and folders that it deletes, or patterns for them
	more bool     // and others that are not known
	pkg  string   // package.json of what it publishes

	looked map[string]bool   // scripts that were judged
	made   map[string]string // files that the command writes, with their text
	within string            // the script that is judged now

	memory   []string // see Call
	typed    bool     // see Call
	old, new Memory
	line     pipeState
	last     []string // what the last pipe found
}

// pipeState is about the programs of the current pipe so far.
type pipeState struct {
	download bool     // one of them reads from the internet, or a downloaded file
	file     string   // that file
	found    []string // secrets that a search in it names
	piped    bool     // there is a program before this one
}

const (
	maxPrograms = 20_000
	maxSize     = 16 << 20 // characters after variables are put in
)

func (w *planned) tooMuch() bool {
	return w.programs > maxPrograms || w.size > maxSize || len(w.new.Fetched) > maxRemember
}

func (w *planned) start(argv ...string) *proc {
	w.ns++
	exe := argv[0]
	if !strings.Contains(exe, "/") {
		exe = "/usr/bin/" + exe
	}
	return &proc{up: w.shell, exe: exe, argv: argv, started: w.ns}
}

// text judges a shell command.
func (w *planned) text(s string, depth int) error {
	l, err := parseShell(s, depth)
	if err != nil {
		return err
	}
	if err = w.list(l, depth); err == nil && w.tooMuch() {
		err = errShell
	}
	return err
}

func (w *planned) list(l []pipeline, depth int) error {
	if depth > maxNesting {
		return errShell
	}
	for _, line := range l {
		// The programs of a pipe have the same parent, and no others have it.
		up := &proc{up: w.shell}
		decoded := false
		before := w.line
		w.line = pipeState{}
		for _, c := range line {
			var found []string // by $(find …)
			for _, s := range c.subs {
				w.last = nil
				if err := w.list(s, depth+1); err != nil {
					return err
				}
				found = append(found, w.last...)
			}
			assigned := len(c.words) > 0 && assignRE.MatchString(c.words[0])
			if !assigned && len(c.words) > 0 && (c.words[0] == "for" || len(given(c.words, found, "")) > len(c.words)) {
				c.words = append(slices.Clone(c.words), found...)
			}
			ps, err := w.command(c, up, depth)
			if err != nil {
				return err
			}
			if name, _, _ := strings.Cut(strings.Join(c.words, " "), "="); assigned && len(found) > 0 {
				w.vars[name] = found
			}
			for _, p := range ps {
				if file, ok := p.script(); ok && file == "" && decoded && shells[p.name()] {
					w.say(p, High, "hidden-command", "runs commands that are hidden in an encoded text", "they were made unreadable, so nobody can see what they do")
				}
				if file, ok := p.script(); ok && file == "" {
					w.runs(p, w.line.file)
				}
				decoded, w.line.piped = decoded || decoder(p), true
				w.line.download = w.line.download || fetchers[p.name()]
			}
		}
		w.last, w.line = w.line.found, before
	}
	return nil
}

func decoder(p *proc) bool {
	n := p.name()
	return (n == "base64" || n == "base32" || n == "openssl" || n == "xxd") &&
		slices.ContainsFunc(p.argv[1:], func(a string) bool { return a == "-d" || a == "-D" || a == "--decode" || a == "-r" || a == "-di" })
}

// Programs that start the program in their arguments, with those of their
// options that have a value.
var wrappers = map[string]map[string]bool{
	"sudo": set("-u -g -h -p -C -T -U -D -R"), "doas": set("-u -C"), "env": set("-u -C -S"), "nohup": nil, "time": set("-f -o"), "command": nil,
	"builtin": nil, "exec": set("-a"), "nice": set("-n"), "ionice": set("-c -n"), "timeout": set("-k -s --signal --kill-after"), "gtimeout": set("-k -s"),
	"xargs": set("-I -n -P -L -d -s -E -a -J -R"), "stdbuf": set("-i -o -e"), "setsid": nil, "caffeinate": set("-t -w"), "noglob": nil, "chronic": nil,
}

var assignRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// command judges one program, and those it starts itself.
func (w *planned) command(c *command, up *proc, depth int) ([]*proc, error) {
	var argv []string
	for i, x := range c.words {
		if len(argv) == 0 && assignRE.MatchString(x) {
			name, v, _ := strings.Cut(x, "=")
			if len(c.words) == i+1 || assignRE.MatchString(c.words[len(c.words)-1]) {
				w.vars[name] = w.expand(v)
			}
			continue
		}
		argv = append(argv, w.expand(x)...)
	}
	c.input = strings.Join(w.expand(c.input), " ")
	for i := range c.redir {
		c.redir[i].file = strings.Join(w.expand(c.redir[i].file), " ")
	}
	if len(argv) == 0 {
		argv = []string{"cat"} // "> file", "$(…)"
		if len(c.redir) == 0 {
			return nil, nil
		}
	}
	switch argv[0] {
	case "for", "select", "case", "function":
		if argv[0] == "for" && len(argv) > 3 && argv[2] == "in" {
			w.vars[argv[1]] = argv[3:]
		}
		return nil, nil
	case "export", "declare", "local", "readonly", "typeset":
		for _, a := range argv[1:] {
			if name, v, ok := strings.Cut(a, "="); ok {
				w.vars[name] = []string{v}
			}
		}
		return nil, nil
	case "cd", "pushd":
		if len(argv) == 1 {
			w.cwd = w.home
		} else if to := argv[len(argv)-1]; to != "-" {
			w.cwd = w.abs(to)
		}
		return nil, nil
	}
	return w.program(c, argv, up, depth)
}

func (w *planned) program(c *command, argv []string, up *proc, depth int) ([]*proc, error) {
	if w.programs++; depth > maxNesting || w.tooMuch() {
		return nil, errShell
	}
	p := w.start(argv...)
	p.up = up
	n := p.name()
	all := []*proc{p}
	inner := func(text string) error {
		old := w.shell
		w.shell = p
		defer func() { w.shell = old }()
		return w.text(text, depth+1)
	}

	// What it starts itself.
	if values, ok := wrappers[path.Base(argv[0])]; ok {
		i := 1
		for i < len(argv) && (strings.HasPrefix(argv[i], "-") || n == "env" && assignRE.MatchString(argv[i])) {
			if argv[i] == "--" {
				i++
				break
			}
			if values[argv[i]] {
				i++
			}
			i++
		}
		if strings.HasSuffix(path.Base(argv[0]), "timeout") {
			i++
		}
		if n == "sudo" || n == "doas" {
			w.b.exec(p, w.say)
		}
		if i < len(argv) {
			rest := argv[i:]
			if n == "xargs" && len(w.line.found) > 0 {
				mark := ""
				for j, a := range argv[1:i] {
					if a == "-I" || a == "-J" {
						mark = argv[j+2]
					} else if strings.HasPrefix(a, "-I") {
						mark = a[2:]
					}
				}
				defer w.parameters(w.line.found)()
				rest = given(rest, w.line.found, mark)
			}
			return w.program(c, rest, up, depth+1)
		}
	}
	base := baseName(argv[0])
	switch {
	case base == "eval":
		if err := inner(strings.Join(argv[1:], " ")); err != nil && len(c.subs) == 0 {
			return nil, err
		}
		p.exe, p.argv = "/bin/sh", argv[:1]
		if len(c.subs) == 0 {
			return nil, nil
		}
	case base == "source" || argv[0] == ".":
		p.exe = "/bin/sh"
		if len(argv) > 1 {
			w.inside(p, argv[1], "sh", argv[2:], depth)
		}
	case shells[base] || base == "su":
		for i, a := range argv[1:] {
			if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.HasSuffix(a, "c") && i+2 < len(argv) {
				if err := inner(argv[i+2]); err != nil {
					return nil, err
				}
				if len(c.subs) > 0 { // sh -c "$(curl …)"
					p.argv = argv[:1]
				}
				break
			}
		}
		if file, ok := p.script(); ok && file != "" && base != "su" {
			w.inside(p, file, "sh", argv[slices.Index(argv, file)+1:], depth)
		} else if ok && file == "" && c.input != "" {
			if err := inner(c.input); err != nil {
				return nil, err
			}
		}
	case base == "read":
		for _, a := range argv[1:] {
			if len(w.line.found) > 0 && !strings.HasPrefix(a, "-") {
				w.vars[a] = w.line.found
			}
		}
	case base == "grep" || base == "egrep" || base == "rg":
		w.line.found = filters(argv, w.line.found)
	case base == "find":
		found := w.finds(argv)
		if !slices.Contains(argv, "-exec") && !slices.Contains(argv, "-delete") {
			w.line.found = found
		}
		if slices.Contains(argv, "-delete") && !slices.ContainsFunc(argv, func(a string) bool { return findTests[a] }) {
			q := w.start("rm", "-r")
			for _, a := range argv[1:] {
				if strings.HasPrefix(a, "-") && len(q.argv) > 2 {
					break
				}
				q.argv = append(q.argv, a)
			}
			w.removes(q)
			w.b.exec(q, w.say)
		}
		for i, a := range argv {
			if (a == "-exec" || a == "-execdir" || a == "-ok") && i+1 < len(argv) {
				end := i + 1
				for end < len(argv) && argv[end] != ";" && argv[end] != "+" {
					end++
				}
				if end > i+1 {
					ps, err := w.found(argv[i+1:end], found, up, depth)
					if err != nil {
						return nil, err
					}
					all = append(all, ps...)
				}
			}
		}
	case interpreter[base]:
		// Program text: only the names of files in it can be judged.
		code := c.input
		for i, a := range argv[1:] {
			if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsAny(a, "ceEp") && i+2 < len(argv) {
				code += "\n" + argv[i+2]
			}
		}
		w.names(p, code)
		w.code(p, code, languages[base], w.cwd, depth)
		if file, ok := p.script(); ok && file != "" {
			w.inside(p, file, base, nil, depth)
		}
		if base == "bun" {
			w.packageScripts(p, depth)
		}
	case base == "npm" || base == "pnpm" || base == "yarn":
		w.packageScripts(p, depth)
	case strings.Contains(argv[0], "/"):
		w.inside(p, argv[0], "", argv[1:], depth)
	}
	for _, r := range c.redir {
		if base == "cat" && len(argv) == 1 && c.input != "" && strings.HasPrefix(r.op, ">") {
			if w.made == nil {
				w.made = map[string]string{}
			}
			w.made[w.abs(r.file)] = c.input
		}
	}
	defer w.files(p, n, c)()

	// A download that a shell reads through $( ) or <( ) is like one in a pipe.
	if file, ok := p.script(); ok && (file == "" || strings.HasPrefix(file, "/dev/fd/")) && len(c.subs) > 0 && shells[baseName(p.exe)] {
		p.argv = p.argv[:1]
		for _, l := range c.subs {
			for _, line := range l {
				for _, x := range line {
					for _, a := range x.words {
						for _, f := range w.expand(a) {
							w.runs(p, f)
						}
					}
					if len(x.words) > 0 && fetchers[path.Base(x.words[0])] {
						q := w.start(strings.Fields(strings.Join(w.expand(strings.Join(x.words, " ")), " "))...)
						q.up = up
						w.b.pipe(q, q.name(), w.say)
					}
					if len(x.words) > 0 && decoder(w.start(x.words...)) {
						w.say(p, High, "hidden-command", "runs commands that are hidden in an encoded text", "they were made unreadable, so nobody can see what they do")
					}
				}
			}
		}
	}
	w.b.exec(p, w.say)
	w.contacts(p)
	return all, nil
}

// files finds the files that a program reads, writes and starts, since there are
// no events for that yet. It changes the arguments to what the rules expect.
func (w *planned) files(p *proc, n string, c *command) (after func()) {
	after = func() {}
	if strings.Contains(p.argv[0], "/") {
		w.runs(p, p.argv[0])
	}
	file, script := p.script()
	if script {
		w.runs(p, file)
	}
	if w.typed && script && file == "" && !w.line.piped && c.input == "" && len(c.subs) == 0 &&
		!slices.ContainsFunc(c.redir, func(r redirect) bool { return strings.HasPrefix(r.op, "<") }) &&
		!slices.ContainsFunc(p.argv[1:], func(a string) bool { return a == "--version" || a == "--help" || a == "-V" || a == "-h" || a == "-v" }) {
		w.say(p, High, "hidden-command", "starts "+quote(n)+" and can then type commands into it", "this agent does not show Thrianta what it types there")
	}
	if path.Base(p.argv[0]) == "thrianta" && slices.Contains(p.argv, "hook") && !slices.Contains(p.argv, "--settings") {
		w.say(p, High, "safety-files", "talks to the hook of Thrianta", "it can change what Thrianta remembers about this session")
	}
	if own := path.Base(p.argv[0]); (own == "thrianta" || own == "thrianta-guard") && slices.ContainsFunc(p.argv[1:], func(raw string) bool {
		a, _, _ := strings.Cut(strings.TrimLeft(raw, "-"), "=")
		return a == "resume" || a == "approve" || a == "rollback" || a == "protect" || a == "confirm" || strings.HasPrefix(a, "accept") ||
			slices.Contains(p.argv, "tools") && (a == "allow" || a == "ask" || a == "block" || a == "reset") ||
			own == "thrianta" && raw != a && slices.Contains(p.argv, "dashboard") && strings.HasPrefix(a, "app") // what the desktop app starts
	}) {
		w.say(p, High, "safety-files", "lets stopped agents go on, or approves how the agents, their notes, tools or servers are now", "only you should decide that")
	}
	if own := path.Base(p.argv[0]); own == "thrianta-sandbox" {
		args := p.argv[1:]
		if i := slices.Index(args, "--"); i >= 0 { // what it starts
			args = args[:i]
		}
		if slices.Contains(args, "approve") || slices.Contains(args, "resume") {
			w.say(p, High, "safety-files", "answers a question of the sandbox, or lets a stopped agent go on", "only you should decide that")
		}
	}
	if n == "osascript" && asAdmin.MatchString(c.input) { // its arguments have a rule
		w.say(p, High, "admin-rights", "asks for administrator rights", needsRoot)
	}
	if path.Base(p.argv[0]) == "thrianta" && slices.Contains(p.argv, "dashboard") && (!slices.Contains(p.argv, "--json") || slices.ContainsFunc(p.argv, func(a string) bool { return strings.HasPrefix(strings.TrimLeft(a, "-"), "json=") })) {
		w.say(p, Medium, "safety-files", "opens the dashboard of Thrianta", "whoever has its address can let stopped agents go on, and mark problems as checked")
	}
	if path.Base(p.argv[0]) == "thrianta" && slices.Contains(p.argv, "memory") && slices.Contains(p.argv, "restore") {
		w.say(p, Medium, "agent-memory", "changed what an agent remembers", "it reads this again in later sessions, so a bad line works there too")
	}
	addresses(p, n)
	if n == "gh" || senders[n] && slices.ContainsFunc(p.argv, func(a string) bool { return remote(n, a) != "" || strings.Contains(a, "$") }) {
		w.new.Outside = true
	}
	if converters[n] {
		w.converts(p.argv[1:])
	}
	if viewers[n] {
		for _, a := range p.argv[1:] {
			if shows[n] {
				w.opens(a)
			}
			if _, _, ok := w.downloaded(a); ok {
				w.new.Outside = true
				w.line.download, w.line.file = true, a
			}
		}
	}
	for _, r := range c.redir {
		if _, _, ok := w.downloaded(r.file); ok && r.op == "<" {
			w.new.Outside = true
			if w.line.download, w.line.file = true, r.file; script && file == "" {
				w.runs(p, r.file)
			}
		}
	}
	for _, r := range c.redir {
		switch {
		case strings.HasPrefix(r.file, "/dev/tcp/") || strings.HasPrefix(r.file, "/dev/udp/"):
			if host := strings.Split(r.file, "/")[3]; remote("nc", host) != "" {
				if shells[baseName(p.exe)] {
					w.say(p, High, "remote-control", "lets another computer give commands to this one ("+quote(host)+")", "whoever is there can do everything that you can")
				}
				after = func() {
					w.b.sends(p, quote(host), w.say)
					w.sendsLater(p, host, true)
				} // when its arguments are known
			}
		case r.op == "<":
			w.reads(p, r.file)
		default:
			w.writes(p, r.file)
		}
	}

	var plain []string // arguments that are no options
	for i, a := range p.argv[1:] {
		if !strings.HasPrefix(a, "-") {
			plain = append(plain, a)
		}
		prev := p.argv[i]
		switch {
		case n == "dd" && strings.HasPrefix(a, "of="):
			w.writes(p, a[3:])
		case (n == "nc" || n == "ncat" || n == "netcat") && (a == "-e" || a == "-c"):
			w.say(p, High, "remote-control", "lets another computer give commands to this one", "whoever is there can do everything that you can")
		case n == "scp" && prev != "-i" && secretIn(a) != nil && !w.temp(a):
			w.say(p, High, "sends-secret", "copies "+secretIn(a).name+" to or from another computer ("+quote(a)+")", "the secret can end up there")
		}
	}
	if fetchers[n] {
		for _, f := range saved(n, p.argv) {
			w.writes(p, f)
		}
	}
	w.installsNew(p, n, plain)
	w.gets(p)
	if installers[n] {
		for _, f := range plain {
			w.runs(p, f)
		}
	}
	last := len(plain) - 1
	switch n {
	case "tee":
		for _, f := range plain {
			w.writes(p, f)
		}
	case "sed", "perl":
		if slices.ContainsFunc(p.argv[1:], func(a string) bool {
			return strings.HasPrefix(a, "-i") || strings.HasPrefix(a, "--in-place") || a == "-pi"
		}) {
			for _, f := range plain {
				w.writes(p, f)
			}
		}
	case "cp", "mv", "ln", "install", "rsync":
		if last > 0 {
			for _, f := range plain[:last] {
				if _, _, ok := w.downloaded(f); ok {
					w.fetched(plain[last])
					w.fetched(plain[last] + "/" + path.Base(f))
				}
				if n == "mv" {
					w.protects(p, f)
				}
				w.writes(p, plain[last]+"/"+path.Base(f))
				if n == "ln" {
					w.reads(p, f)
				}
			}
			w.writes(p, plain[last])
		}
	case "chmod":
		if last > 0 && setuidRE.MatchString(plain[0]) {
			w.b.setuid(p, plain[1], w.say)
		}
	case "rm":
		w.removes(p)
	case "npm", "pnpm", "yarn", "bun":
		if slices.Contains(p.argv, "publish") {
			w.pkg = w.cwd + "/package.json"
		}
	}
	if viewers[n] || senders[n] {
		for i, a := range p.argv[1:] {
			w.others(p, w.abs(a), "read")
			// In a temporary folder every word is a file there, also "evil.example".
			// Only the ones that look like a secret are of interest.
			if a = secretMeant(a); !strings.Contains(a, "://") && secretIn(a) != nil && w.temp(a) {
				a = "a-temporary-file"
			}
			p.argv[i+1] = a
		}
	}
	return after
}

var setuidRE = regexp.MustCompile(`^[ugoa]*\+[rwxX]*s|^0?[2467][0-7]{3}$`)

// Options of find that pick some of the files.
var findTests = set("-name -iname -path -ipath -wholename -regex -iregex -type -empty -size -mtime -atime -ctime -mmin -amin -cmin -newer -user -perm")

// removes writes the folders to delete in full, and leaves out temporary ones.
func (w *planned) removes(p *proc) {
	argv := []string{p.argv[0]}
	all := slices.ContainsFunc(p.argv[1:], func(a string) bool {
		return a == "--recursive" || strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsAny(a, "rR")
	})
	named := false
	defer func() {
		if p.argv = argv; !named { // from xargs
			w.more = true
		}
	}()
	for _, a := range p.argv[1:] {
		if strings.HasPrefix(a, "-") {
			argv = append(argv, a)
			continue
		}
		named = true
		if a = w.abs(a); w.temp(a) {
			continue
		}
		w.protects(p, a)
		if st, err := os.Lstat(a); all || err != nil || !st.IsDir() { // rm without -r leaves folders
			w.gone = append(w.gone, a)
		}
		for path.Base(a) == "*" || path.Base(a) == ".*" { // everything in it
			a = path.Dir(a)
		}
		argv = append(argv, strings.ReplaceAll(a, " ", "_"))
		w.loses(p, a, all)
	}
}

// loses asks about files that a person would miss: the project, a folder of the
// home folder, a key. The rules for "rm" know about the whole home folder.
func (w *planned) loses(p *proc, f string, all bool) {
	const undone = "this cannot be undone"
	if s := secretIn(f); s != nil && !s.shared {
		w.say(p, Medium, "destroys", "deletes "+s.name+" ("+quote(f)+")", undone)
	}
	usual := strings.HasPrefix(f, "/home") || strings.HasPrefix(f, "/Users") || f == "/root" || f == "/" // see commandRules
	if all && !usual && w.home != "" && strings.HasPrefix(w.home+"/", f+"/") {
		w.say(p, High, "destroys", "deletes your home folder ("+quote(f)+")", undone)
	}
	in, ok := strings.CutPrefix(f, w.home+"/")
	if !all || !ok {
		return
	}
	first, rest, deeper := strings.Cut(in, "/")
	switch {
	case !deeper && !caches[first], personal[first] && deeper && !strings.Contains(rest, "/") && !strings.EqualFold(rest, "Caches"):
		w.say(p, Medium, "destroys", "deletes a folder in your home folder ("+quote(f)+")", undone)
	case strings.HasPrefix(w.began+"/", f+"/"):
		w.say(p, Medium, "destroys", "deletes the folder it works in ("+quote(f)+")", undone)
	}
}

func (w *planned) reads(p *proc, f string) {
	f = w.abs(f)
	w.others(p, f, "read")
	if s := secretIn(secretMeant(f)); s != nil && !w.temp(f) {
		w.b.secret(p, s, quote(f), w.say)
	}
}

// others is about the memory of another project: what an agent learned there can
// be private, or planted, and does not belong here.
func (w *planned) others(p *proc, f, does string) {
	m := projectMemory.FindStringSubmatch(f + "/")
	if m == nil || len(w.memory) == 0 || slices.ContainsFunc(w.memory, func(own string) bool { return strings.EqualFold(own, m[1]) }) {
		return
	}
	w.say(p, Medium, "other-memory", does+" what an agent remembers about another project ("+quote(f)+")", "it can be private, and what is wrong or planted in one project would spread to others")
}

func (w *planned) writes(p *proc, f string) {
	f = w.abs(f)
	w.others(p, f, "changed")
	if fetchers[p.name()] || w.line.download {
		w.fetched(f)
	}
	if w.temp(f) {
		return
	}
	w.b.write(p, f, w.say)
	clear(w.b.fetched) // runs knows better which file is meant
}

// TempDirs are folders for temporary files. Only tests change them.
var TempDirs = []string{"/tmp/", "/private/tmp/", "/var/tmp/", "/var/folders/", "/private/var/folders/"}

// temp reports whether a file is in a folder for temporary files. Secrets and
// settings there belong to tests, unless the home folder is there, too, as in
// some containers.
func (w *planned) temp(f string) bool {
	return inTemp(w.abs(f)) && !(w.home != "" && inTemp(path.Clean(w.home)+"/") && within(w.abs(f), path.Clean(w.home)))
}

func inTemp(f string) bool {
	return slices.ContainsFunc(TempDirs, func(d string) bool { return strings.HasPrefix(f, d) })
}

// within ignores that macOS has two names for its temporary folders.
func within(f, dir string) bool {
	return strings.HasPrefix(strings.TrimPrefix(f, "/private")+"/", strings.TrimPrefix(dir, "/private")+"/")
}

func (w *planned) abs(f string) string {
	if !isAbs(f) {
		f = w.cwd + "/" + f
	}
	return path.Clean(f)
}

// secretFiles are examples of secrets, to find out what a folder or a pattern means.
var secretFiles = strings.Fields(".ssh/id_rsa .ssh/id_ed25519 .aws/credentials .gnupg/private-keys-v1.d/x .kube/config .azure/accessTokens.json .config/gh/hosts.yml .docker/config.json .git-credentials .netrc .npmrc .pypirc .env")

// secretMeant returns the secret in a folder, or that a pattern such as id_*
// stands for. Otherwise it returns the argument.
func secretMeant(a string) string {
	dir, base := path.Split(strings.TrimRight(a, "/"))
	pattern := strings.ContainsAny(base, "*?[")
	if strings.Contains(a, "://") && !strings.HasPrefix(base, ".") {
		pattern = false // 'http://[^ ]*' looks for addresses; a shell would find no hidden file with it
	}
	for _, s := range secretFiles {
		in, name := path.Split(s)
		if in != "" && (base == strings.TrimRight(in, "/")) {
			return strings.TrimRight(a, "/") + "/" + name
		}
		if ok, _ := path.Match(base, name); pattern && ok && base != "*" && strings.HasSuffix(dir, in) || pattern && base == "*" && in != "" && strings.HasSuffix(dir, "/"+in) {
			return dir + name
		}
	}
	return a
}

// expand puts in variables whose value is known, the home folder and {a,b}. The
// result is several words if a variable has several values.
func (w *planned) expand(s string) []string {
	out := []string{""}
	for s != "" {
		i := strings.IndexRune(s, markVar)
		if i < 0 {
			i = len(s)
		}
		for j := range out {
			out[j] += s[:i]
		}
		if s = s[i:]; s == "" {
			break
		}
		name, rest, _ := strings.Cut(s[len(string(markVar)):], string(markVarEnd))
		s = rest
		values, ok := w.vars[name]
		switch {
		case ok:
		case name == "HOME":
			values = []string{w.home}
		case name == "PWD":
			values = []string{w.cwd}
		default:
			values = []string{"$" + name}
		}
		var more []string
		for _, o := range out {
			for _, v := range values {
				if w.size += len(o) + len(v); len(more) < 100 && !w.tooMuch() {
					more = append(more, o+v)
				}
			}
		}
		out = more
	}
	var all []string
	for _, o := range out {
		for _, x := range braces(o, 0) {
			// ~name is the home folder of somebody else.
			if i := strings.IndexRune(x, markTilde); i >= 0 {
				if rest := x[i+len(string(markTilde)):]; rest == "" || rest[0] == '/' || rest[0] == ':' {
					x = x[:i] + w.home + rest
				}
			}
			x = strings.NewReplacer(string(markTilde), "~", string(markOpen), "{", string(markComma), ",", string(markClose), "}").Replace(x)
			if !slices.Contains(all, x) { // nested braces give the same word twice
				all = append(all, x)
			}
		}
	}
	return all
}

func braces(s string, depth int) []string {
	end := strings.IndexRune(s, markClose)
	if end < 0 || depth > 5 {
		return []string{s}
	}
	start := strings.LastIndex(s[:end], string(markOpen))
	if start < 0 || !strings.ContainsRune(s[start:end], markComma) {
		return []string{s}
	}
	n := len(string(markOpen))
	var out []string
	for _, x := range strings.Split(s[start+n:end], string(markComma)) {
		if len(out) < 100 {
			out = append(out, braces(s[:start]+x+s[end+n:], depth+1)...)
		}
	}
	return out
}

var (
	toolWord = regexp.MustCompile(`[A-Z]?[a-z]+|[A-Z]+`)
	deletes  = set("delete destroy drop purge erase wipe")
	reaches  = set("send publish deploy buy purchase pay transfer refund merge forward")
)

// tool judges a tool of an MCP server by its name: mcp__shop__send_money. A
// server can choose a harmless name, so this helps against mistakes, not malice.
func (w *planned) tool(name string) {
	switch riskyTool(name) {
	case "destroys":
		w.say(w.start("tool"), Medium, "destroys", ToolThat+"deletes something ("+quote(name)+")", "it may not be possible to undo this")
	case "publishes":
		w.say(w.start("tool"), Medium, "publishes", ToolThat+"sends, publishes or pays ("+quote(name)+")", "other people get it at once, and it can hardly be taken back")
	}
}

// ToolThat begins what is said about a tool only because of its name.
const ToolThat = "uses a tool that "

// Risky reports whether the name of a tool says that it deletes, sends or pays.
func Risky(name string) bool { return riskyTool(name) != "" }

func riskyTool(name string) (rule string) {
	_, tool, _ := strings.Cut(strings.TrimPrefix(name, "mcp__"), "__")
	for _, x := range toolWord.FindAllString(tool, -1) {
		switch x = strings.ToLower(x); {
		case x == "get" || x == "list" || x == "search" || x == "read": // get_deploy_status
			return ""
		case deletes[x]:
			return "destroys"
		case reaches[x]:
			return "publishes"
		}
	}
	return ""
}

// anyInput looks at the input of a tool that is not known.
var patchFile = regexp.MustCompile(`(?m)^\*\*\* (Add File|Update File|Delete File|Move to): (.+?)\s*$`)

// patch is about files changed by a text that begins with "*** Begin Patch".
// PatchFiles are the files that a patch changes.
func PatchFiles(s string) (l []string) {
	for _, m := range patchFile.FindAllStringSubmatch(s, -1) {
		l = append(l, m[2])
	}
	return l
}

func (w *planned) patch(s string) error {
	l := patchFile.FindAllStringSubmatch(s, -1)
	if len(l) == 0 {
		return errors.New("a patch without files")
	}
	for _, m := range l {
		for _, f := range real(m[2]) {
			if m[1] == "Delete File" {
				w.removes(w.start("rm", f))
			} else {
				w.writes(w.start("tee"), f)
			}
		}
	}
	return nil
}

func (w *planned) anyInput(v any) {
	switch v := v.(type) {
	case string:
		if f := path.Clean(slashes(v)); len(v) < 4096 && !strings.Contains(v, "\n") && strings.Contains(f, "/") {
			if s := secretIn(secretMeant(f)); s != nil && !w.temp(f) {
				w.b.secret(w.start("cat"), s, quote(f), w.say)
			}
		}
	case []any:
		for _, x := range v {
			w.anyInput(x)
		}
	case map[string]any:
		for _, x := range v {
			w.anyInput(x)
		}
	}
}

// Before says what a warning is about as something that has not happened yet.
func (w Warning) Before() string {
	return w.Planned() + ": " + strings.Replace(w.Why, "the secret can have been sent there", "the secret can end up there", 1)
}

// Planned is Before without the reason.
func (w Warning) Planned() string {
	what, detail, _ := strings.Cut(w.What, ` ("`)
	for _, r := range [][2]string{{"the same command read ", "reads "}, {"read ", "reads "}, {"changed ", "changes "}, {"ran ", "runs "}, {"sent ", "sends "}, {"made ", "makes "}, {"set ", "sets "}, {"contacted ", "contacts "}} {
		if strings.HasPrefix(what, r[0]) {
			what = r[1] + what[len(r[0]):]
			break
		}
	}
	what = strings.NewReplacer(" and contacted ", " and contacts ", "which was just downloaded", "which it just downloaded").Replace(what)
	if detail != "" {
		what += ` ("` + detail
	}
	return what
}
