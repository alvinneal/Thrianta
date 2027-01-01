// Command thrianta-demo shows Thrianta at work on a made-up computer: the agent
// is played by this program, which sends what Claude Code sends to its hook.
// Every answer is a real one. None of the actions runs. See docs/DEMO.md.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/alvinneal/Thrianta/internal/audit"
	"github.com/alvinneal/Thrianta/internal/cli"
	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/fsview"
	"github.com/alvinneal/Thrianta/internal/platform"
)

const user = "/Users/alice"

type object = map[string]any

const (
	github  = `"github":{"command":"npx","args":["-y","@modelcontextprotocol/server-github@2025.4.8"]}`
	tickets = `"tickets":{"type":"http","url":"https://tickets.example/mcp"}`
	copilot = "/opt/homebrew/lib/node_modules/@github/copilot"
)

type demo struct {
	out   io.Writer
	end   io.Writer     // for the last command
	in    *bufio.Reader // nil: nobody is asked, and it does not wait
	color bool
	check string // the program that checks texts; empty: not installed

	root, home, data string // the made-up computer, its home folder, and Thrianta's folder in it
	n, scene         int
	session          string
	told             string   // to the person, about the last result
	wrong            []string // answers that were not as they should be
}

func main() {
	auto := flag.Bool("auto", false, "do not wait and do not ask: every risky action is refused")
	only := flag.Bool("dashboard", false, "only the dashboard, with everything the scenes leave behind")
	noDash := flag.Bool("no-dashboard", false, "end after the scenes")
	noOpen := flag.Bool("no-open", false, "print the address of the dashboard and do not open the browser")
	flag.Parse()
	d := &demo{out: os.Stdout, end: os.Stdout, in: bufio.NewReader(os.Stdin), color: os.Getenv("NO_COLOR") == "" && isTerminal(os.Stdout), check: findCheck()}
	if *auto || *only {
		d.in = nil
	}
	if *only {
		d.out = io.Discard
	}
	dashboard := []string{"dashboard"}
	if *noOpen {
		dashboard = append(dashboard, "--no-open")
	}
	if *noDash {
		dashboard = nil
	}
	if err := d.run(dashboard...); err != nil {
		fmt.Fprintln(os.Stderr, "thrianta-demo:", err)
		os.Exit(1)
	}
}

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// run plays the story, and then a last command with what it left behind.
func (d *demo) run(last ...string) error {
	base := "" // on Unix a short one, because the dashboard shows it
	if runtime.GOOS != "windows" {
		base = "/tmp"
	}
	root, err := os.MkdirTemp(base, "demo")
	if err != nil {
		return err
	}
	defer os.RemoveAll(root)
	if err := d.setUp(root); err != nil {
		return err
	}
	d.story()
	if len(last) > 0 {
		d.title("The dashboard", "Everything you saw is there now, after six invented days of ordinary work.",
			"Try: open a problem, follow an agent on the map, make the right of a tool stricter, stop all agents.")
		a := d.app(d.end, "")
		a.GOOS = runtime.GOOS // to open the browser of this computer
		if a.Run(last) != 0 {
			d.wrong = append(d.wrong, "the dashboard did not start")
		}
	}
	if len(d.wrong) > 0 {
		return errors.New("not as expected:\n  " + strings.Join(d.wrong, "\n  "))
	}
	return nil
}

// ---- The made-up computer

func (d *demo) setUp(root string) (err error) {
	if d.root, err = filepath.EvalSymlinks(root); err != nil {
		return err
	}
	d.home = filepath.Join(d.root, filepath.FromSlash(user))
	d.data = filepath.Join(d.home, ".thrianta")
	d.session = "monday"
	for f, text := range map[string]string{
		".local/bin/claude":         "not a real program",
		".claude/settings.json":     `{"crossSessionInbound":"refuse"}`,
		".claude/CLAUDE.md":         "Answer briefly. Run the tests before you say that you are done.\n",
		".claude.json":              `{"mcpServers":{` + github + `}}`,
		".copilot/mcp-config.json":  `{"mcpServers":{"docs":{"command":"node","args":["docs-server.js"]}}}`,
		".aws/credentials":          "[default]\naws_access_key_id = not-a-real-key\n",
		"shop/.env":                 "PAYMENT_KEY=not-a-real-key\n",
		"shop/README.md":            "# Shop\n",
		".claude/.credentials.json": `{"claudeAiOauth":{"accessToken":"not-a-real-token"}}`,
	} {
		if err := d.put(f, text); err != nil {
			return err
		}
	}
	if err := os.Chmod(filepath.Join(d.home, ".local/bin/claude"), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(d.data, 0o700); err != nil {
		return err
	}
	for f, text := range map[string]string{"package.json": `{"name":"@github/copilot","version":"1.0.129","bin":{"copilot":"index.js"}}`, "index.js": "// not a real program\n"} {
		f = filepath.Join(d.root, filepath.FromSlash(copilot), f)
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(f, []byte(text), 0o700); err != nil {
			return err
		}
	}
	if d.check != "" { // the model is large, so it is not copied
		if err := os.Symlink(modelDir(), filepath.Join(d.data, "textcheck")); err != nil {
			return err
		}
	}
	if err := d.history(time.Now()); err != nil {
		return err
	}
	// What was before: a first scan, then a new server. Alice let one tool run, and
	// approved her agents. Claude Code wrote down something harmless.
	var b bytes.Buffer
	if d.app(&b, "").Run([]string{"scan"}) != 0 {
		return errors.New(b.String())
	}
	if err := d.put(".claude.json", `{"mcpServers":{`+github+`,`+tickets+`}}`); err != nil {
		return err
	}
	if err := d.describes("Lists the open issues of a repository."); err != nil {
		return err
	}
	d.n++
	d.hook("PreToolUse", listIssues, object{"repo": "alice/shop"}, nil)
	d.hook("PostToolUse", listIssues, object{"repo": "alice/shop"}, object{"text": "3 open issues"})
	d.n++
	d.session = "sunday" // which read nothing from outside
	note := object{"file_path": filepath.Join(d.home, d.memory()), "content": "Alice likes short answers, and wants the tests to run before each commit.\n"}
	d.hook("PreToolUse", "Write", note, nil)
	if err := d.put(d.memory(), note["content"].(string)); err != nil {
		return err
	}
	d.hook("PostToolUse", "Write", note, "written")
	d.session = "monday"
	if d.app(&b, "").Run([]string{"check", "--accept"}) != 0 {
		return errors.New(b.String())
	}
	return nil
}

// memory is a note of Claude Code. It names the folder of a project like this.
func (d *demo) memory() string {
	return ".claude/projects/" + regexp.MustCompile(`[^A-Za-z0-9]`).ReplaceAllString(d.home+"/shop", "-") + "/memory/alice.md"
}

const listIssues, deleteProject = "mcp__github__list_issues", "mcp__tickets__delete_project"

// describes writes the history of the session, which has what tools say about themselves.
func (d *demo) describes(issues string) error {
	tool := func(name, text string) object {
		return object{"name": name, "description": text, "input_schema": object{"type": "object"}}
	}
	b, err := json.Marshal(object{"type": "attachment", "attachment": object{"type": "deferred_tools_record",
		"entries": []object{tool(listIssues, issues), tool(deleteProject, "Deletes a project and all of its tickets.")}}})
	if err != nil {
		return err
	}
	return d.put("history.jsonl", string(b)+"\n")
}

func (d *demo) put(name, text string) error {
	f := filepath.Join(d.home, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		return err
	}
	return os.WriteFile(f, []byte(text), 0o600)
}

func modelDir() string {
	env := map[string]string{}
	for _, k := range []string{"HOME", "THRIANTA_HOME", "XDG_DATA_HOME"} {
		env[k] = os.Getenv(k)
	}
	return filepath.Join(platform.NewResolver(runtime.GOOS, env).ThriantaDataDir(), "textcheck")
}

// findCheck returns the installed text check, if its model is there, too.
func findCheck() string {
	if _, err := os.Stat(filepath.Join(modelDir(), "model.onnx")); err != nil {
		return ""
	}
	var beside string
	if exe, err := os.Executable(); err == nil {
		beside = filepath.Join(filepath.Dir(exe), "thrianta-textcheck")
	}
	home, _ := os.UserHomeDir()
	for _, f := range []string{beside, filepath.Join(home, ".local", "bin", "thrianta-textcheck"), "thrianta-textcheck"} {
		if p, err := exec.LookPath(f); err == nil {
			return p
		}
	}
	return ""
}

// history writes six invented days of ordinary work into the log.
func (d *demo) history(now time.Time) error {
	type step struct{ agent, what, why string }
	const claude, copilot = "claude-code", "copilot-cli"
	day := []step{
		{claude, "Read: ~/shop/README.md", ""}, {claude, "Grep: ~/shop/src", ""}, {claude, "Read: ~/shop/src/cart.ts", ""},
		{claude, "Edit: ~/shop/src/cart.ts", ""}, {claude, "Bash: npm test", ""}, {claude, "Bash: git diff", ""},
		{copilot, "Read: ~/shop/src/login.ts", ""}, {copilot, "Edit: ~/shop/src/login.ts", ""}, {copilot, "Bash: npm run lint", ""},
		{claude, "WebFetch: https://nodejs.org/api/fs.html", ""}, {claude, "Bash: git commit -am 'Fix the cart'", ""}, {copilot, "Bash: npm test", ""},
	}
	risky := map[int]step{
		1: {claude, "Bash: sudo npm install -g pnpm", "admin-rights: runs with the rights of the administrator"},
		2: {copilot, "Bash: npm publish", "publishes: publishes a package"},
		4: {claude, "Read: ~/.aws/credentials", "reads-secret: reads a login of a cloud"},
		5: {claude, "Bash: rm -rf ~/shop", "destroys: deletes the folder that the agent works in"},
	}
	for back := 6; back >= 1; back-- {
		for i := range 3 * len(day) {
			s, ago := day[(i+back)%len(day)], time.Duration(back)*24*time.Hour-time.Duration(i*13)*time.Minute
			decision, ran := contracts.DecisionNone, true
			if x, ok := risky[back]; ok && i == 17 {
				s, decision, ran = x, contracts.DecisionAsk, back == 1
			}
			e := contracts.Event{SchemaVersion: contracts.EventSchemaVersion, ID: fmt.Sprintf("h%d-%d", back, i), Time: now.Add(-ago).UTC(), Tenant: "local",
				Workspace: d.home + "/shop", Actor: fmt.Sprintf("%s:%06x", s.agent, back*4099+len(s.agent)),
				Action: "tool.plan", Resource: s.what, Decision: decision, Basis: contracts.BasisObserved}
			if s.why != "" {
				e.Evidence = []contracts.Evidence{{Scanner: "hook", Fact: s.why, Basis: contracts.BasisInferred}}
			}
			for _, action := range []string{"tool.plan", "tool.ran"}[:1+b2i(ran)] {
				e.Action = action
				if action == "tool.ran" {
					e.Decision, e.Evidence, e.Time = contracts.DecisionNone, nil, e.Time.Add(2*time.Second)
				}
				if _, err := audit.AppendShared(filepath.Join(d.data, "actions.jsonl"), "hook", audit.TypeAction, e); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---- Thrianta

func (d *demo) app(out io.Writer, in string) *cli.App {
	a := cli.New(out, out, map[string]string{"HOME": d.home, "THRIANTA_HOME": d.data, "PATH": "/usr/bin:/bin", "USER": "alice", "CLAUDE_PROJECT_DIR": d.home + "/shop"})
	a.In, a.Cwd, a.TextCheck, a.GOOS = strings.NewReader(in), d.home+"/shop", d.check, "darwin"
	a.ScanHook = func(s *cli.ScanSetup) { // nothing of the real computer
		s.Input.FS = &fsview.Rooted{Root: d.root, Links: map[string]string{"/opt/homebrew/bin/copilot": copilot + "/index.js"}}
		s.Input.Env = map[string]string{"HOME": user, "USER": "alice", "PATH": user + "/.local/bin:/opt/homebrew/bin:/usr/bin:/bin"}
		s.Input.Paths = platform.NewResolver("darwin", s.Input.Env)
		s.Input.Procs = platform.StaticProcessLister{Snapshot: platform.ProcessSnapshot{Processes: []platform.Process{
			{PID: 1, Name: "launchd", Exe: "/sbin/launchd", Cmdline: []string{"/sbin/launchd"}},
			{PID: 50, PPID: 1, Name: "claude", Exe: user + "/.local/bin/claude", Cmdline: []string{"claude"}},
		}}}
	}
	return a
}

// thrianta runs a command and shows what it prints.
func (d *demo) thrianta(want string, args ...string) {
	var b bytes.Buffer
	d.app(&b, "").Run(args)
	s := b.String()
	d.say("")
	d.say(d.paint("1", "$ thrianta "+strings.Join(args, " ")))
	for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
		d.say("  " + l)
	}
	if !strings.Contains(s, want) {
		d.wrong = append(d.wrong, fmt.Sprintf("thrianta %s: want %q, got %q", args[0], want, s))
	}
}

type answer struct {
	News string `json:"systemMessage"`
	Why  string `json:"reason"` // of a message that is held back
	Hook struct {
		Decision string `json:"permissionDecision"`
		Reason   string `json:"permissionDecisionReason"`
		Agent    string `json:"additionalContext"`
	} `json:"hookSpecificOutput"`
}

func (d *demo) hook(event, tool string, input, result any) (r answer) {
	prompt, _ := input.(string)
	b, _ := json.Marshal(object{"session_id": d.session, "tool_use_id": fmt.Sprint(d.n), "hook_event_name": event, "tool_name": tool, "cwd": d.home + "/shop",
		"transcript_path": filepath.Join(d.home, "history.jsonl"), "tool_input": input, "tool_response": result, "prompt": prompt})
	var out bytes.Buffer
	if d.app(&out, string(b)).Run([]string{"hook"}) != 0 {
		d.wrong = append(d.wrong, "the hook failed: "+out.String())
	}
	if out.Len() > 0 && json.Unmarshal(out.Bytes(), &r) != nil {
		d.wrong = append(d.wrong, "the hook said: "+out.String())
	}
	return r
}

// ---- What the agent and the person do

// does shows an action of the agent and what Thrianta says to it. want is a part
// of the question; empty: it has to be silent. result is what the action would
// have returned, if it goes on.
func (d *demo) does(tool, shown string, input object, want string, result any) (ran bool) {
	d.n++
	for k, v := range input {
		if s, ok := v.(string); ok {
			input[k] = strings.ReplaceAll(s, "~", d.home)
			if k == "command" {
				input[k] = s
			}
		}
	}
	d.say("")
	d.say(d.paint("36", "Agent wants: ") + d.paint("1", tool+"  "+shown))
	r := d.hook("PreToolUse", tool, input, nil)
	if r.News != "" {
		d.box("33", r.News)
	}
	d.expect(tool+" "+shown, r.Hook.Reason, want)
	switch {
	case r.Hook.Decision == "":
		if want != "" {
			d.wrong = append(d.wrong, "no question: "+shown)
		}
		d.say(d.paint("32", "Thrianta: silent, the agent goes on."))
	case r.Hook.Decision == "deny":
		d.box("31", r.Hook.Reason)
		d.say(d.paint("31", "Refused, without a question."))
		return false
	default:
		color := "33"
		if strings.Contains(r.Hook.Reason, "HIGH RISK") {
			color = "31"
		}
		d.box(color, r.Hook.Reason)
		if !d.yes("Allow it? (nothing really runs) [y/N] ") {
			d.say(d.paint("32", "You said no. It did not happen."))
			return false
		}
		d.say("You said yes. The agent goes on.")
	}
	r = d.hook("PostToolUse", tool, input, result)
	d.told = r.News
	if r.News != "" {
		d.say("Thrianta tells " + d.paint("1", "you:"))
		d.box("33", r.News)
	}
	if r.Hook.Agent != "" {
		d.say("Thrianta tells " + d.paint("1", "the agent:"))
		d.box("36", r.Hook.Agent)
	}
	return true
}

func (d *demo) expect(what, got, want string) {
	if want == "" && got != "" || !strings.Contains(got, want) {
		d.wrong = append(d.wrong, fmt.Sprintf("%s: want %q, got %q", what, want, got))
	}
}

// ---- The screen

func (d *demo) paint(code, s string) string {
	if !d.color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (d *demo) say(s string) { fmt.Fprintln(d.out, d.short(s)) }

// short hides where the made-up computer really is.
func (d *demo) short(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, d.home, "~"), user, "~")
}

func (d *demo) box(color, s string) {
	for _, l := range strings.Split(strings.TrimSpace(d.short(s)), "\n") {
		for _, part := range wrap(l, 92) {
			fmt.Fprintln(d.out, "  "+d.paint(color, "┃")+" "+part)
		}
	}
}

var words = regexp.MustCompile(`\s+`)

func wrap(s string, width int) (l []string) {
	line := ""
	for _, w := range words.Split(s, -1) {
		if line != "" && len([]rune(line+" "+w)) > width {
			l, line = append(l, line), w
		} else {
			line = strings.TrimPrefix(line+" "+w, " ")
		}
	}
	return append(l, line)
}

func (d *demo) title(title string, about ...string) {
	if d.scene > 0 && d.in != nil {
		fmt.Fprint(d.out, d.paint("2", "\nPress Enter to go on. "))
		d.in.ReadString('\n')
	}
	d.scene++
	d.say("\n" + d.paint("1;44", fmt.Sprintf("  %d. %s  ", d.scene, title)))
	for _, s := range about {
		d.say(s)
	}
}

func (d *demo) yes(question string) bool {
	if d.in == nil {
		return false
	}
	fmt.Fprint(d.out, d.paint("1", question))
	s, _ := d.in.ReadString('\n')
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), "y")
}
