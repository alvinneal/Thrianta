// Package cli implements the thrianta command line.
package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strings"

	"github.com/alvinneal/Thrianta/internal/audit"
	"github.com/alvinneal/Thrianta/internal/fsview"
	"github.com/alvinneal/Thrianta/internal/platform"
	"github.com/alvinneal/Thrianta/internal/store"
	"github.com/alvinneal/Thrianta/internal/watch"
)

// App holds CLI state. Tests construct it directly with a custom
// environment and data dir.
type App struct {
	In       io.Reader // nil: standard input
	Out, Err io.Writer
	Env      map[string]string
	agent    string     // that started the hook
	news     string     // about the memory of the agent, for the person
	hint     string     // and for the agent, with a message of the person
	returned string     // by the action, if an answer has to repeat it
	orders   bool       // and something in it seems to give orders
	refuse   bool       // the hook does not ask, but refuses
	call     watch.Call // that the hook is about
	session  string     // of the agent
	GOOS     string
	Cwd      string

	// Hooks for tests: override how a scan sees the machine.
	ScanHook func(*ScanSetup)

	// The program that checks what an agent read. Empty: the one beside this.
	TextCheck string

	system  *outside // nil: there is none to use
	disk    func(dir string) (encrypted, known bool)
	notes   int // about the log of actions in there; -1: could not be read
	dataDir string
	json    bool
	st      *store.Store
	log     *audit.Log
}

func New(out, errw io.Writer, env map[string]string) *App {
	cwd, _ := os.Getwd()
	return &App{Out: out, Err: errw, Env: env, GOOS: platform.HostOS, Cwd: cwd}
}

// usageError makes Run exit with status 2.
type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

const usage = `thrianta: local-first security control plane for AI agents (Phase 1: discovery)

Usage:
  thrianta scan [--probe-versions] [--project DIR]... [--json]
  thrianta inventory list [--kind K] [--json]
  thrianta inventory show <id|name> [--json]
  thrianta inventory add --file agent.yaml | --name N [--kind agent] [--exec PATH] [--launch CMD] [--config PATH]... [--mcp-format F] [--tag T]... [--notes S]
  thrianta inventory edit <id|name> [--name N] [--exec PATH] [--launch CMD] [--config PATH]... [--mcp-format F] [--notes S] [--version V]
  thrianta inventory tag <id|name> TAG... [--remove]
  thrianta inventory disable <id|name> [--enable]
  thrianta inventory remove <id|name>
  thrianta inventory export [--json]
  thrianta sbom [DIR...] [--addons] [--image FILE]... [--for NAME] [--packages] [--code] [--osv DIR] [--approve | --check] [--json]
                                        what MCP servers, plugins and skills consist of (thrianta sbom --help says more)
  thrianta graph [--format text|json|dot]
  thrianta changes [--since <scan-id>] [--all] [--json]
  thrianta coverage [--scan <scan-id>] [--json]
  thrianta audit verify [--json]
  thrianta watch [FILE] [--json]        warn about risky actions in a sandbox's event log (default: standard input)
  thrianta hook [--settings]            ask before a risky action (--settings prints how to set it up; --agent copilot, codex, gemini or antigravity)
  thrianta actions [--all] [--json]     what the hook asked about and what happened then; checks that its log was not changed
  thrianta tools [allow|ask|block|reset NAME...]    what each connected tool may do without a question, or change that
  thrianta memory [--check] [--json]    what Claude Code remembers between sessions, and who changed it (--check looks for orders in it)
  thrianta memory show N | restore N    print an earlier version of such a file, or put it back
  thrianta memory confirm [N...|all]    show the notes that you did not confirm yet, or confirm them: others expire
  thrianta check [--accept]  are the agents still as you approved them, and does the hook still ask
  thrianta replay  would the rules of now ask about the same actions as in the last 7 days
  thrianta pause [--why TEXT] | resume  something is suspicious: stop all agents at once, or let them go on
  thrianta dashboard [--no-open]        show all of this live in your browser, for this computer only
  thrianta schema [<name>] [--json]     data contracts: field table, or JSON Schema with --json

Global flags (accepted by every command):
  --json            machine-readable output
  --data-dir DIR    Thrianta data dir (default: per-OS user data dir, or $THRIANTA_HOME)
`

// Run executes a command line and returns the process exit code.
func (a *App) Run(args []string) int {
	defer a.close()
	a.Out, a.Err = newSafeWriter(a.Out), newSafeWriter(a.Err)
	err := a.dispatch(args)
	if err == nil {
		return 0
	}
	var cw copilotWarning
	if errors.As(err, &cw) {
		fmt.Fprintln(a.Err, cw)
		return 2
	}
	if errors.Is(err, errNotApproved) {
		return 3
	}
	var ue usageError
	code := 1
	if errors.As(err, &ue) || errors.Is(err, flag.ErrHelp) {
		code = 2
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if a.json {
		b, _ := json.Marshal(map[string]string{"error": err.Error()})
		fmt.Fprintln(a.Err, string(b))
	} else {
		fmt.Fprintln(a.Err, "thrianta:", err)
		if code == 2 {
			fmt.Fprint(a.Err, "\n"+usage)
		}
	}
	return code
}

func (a *App) dispatch(args []string) error {
	if len(args) == 0 {
		return usageError{"no command given"}
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "scan":
		return a.cmdScan(rest)
	case "sbom":
		return a.cmdSBOM(rest)
	case "inventory", "inv":
		if len(rest) == 0 {
			return usageError{"inventory: subcommand required"}
		}
		return a.cmdInventory(rest[0], rest[1:])
	case "graph":
		return a.cmdGraph(rest)
	case "changes":
		return a.cmdChanges(rest)
	case "coverage":
		return a.cmdCoverage(rest)
	case "watch":
		return a.cmdWatch(rest)
	case "hook":
		return a.cmdHook(rest)
	case "actions":
		return a.cmdActions(rest)
	case "replay":
		return a.cmdReplay(rest)
	case "check":
		return a.cmdCheck(rest)
	case "pause", "resume":
		return a.cmdPause(cmd, rest)
	case "tools":
		return a.cmdTools(rest)
	case "memory":
		return a.cmdMemory(rest)
	case "dashboard":
		return a.cmdDashboard(rest)
	case "schema":
		return a.cmdSchema(rest)
	case "audit":
		if len(rest) == 0 || rest[0] != "verify" {
			return usageError{"audit: only 'verify' is supported"}
		}
		return a.cmdAuditVerify(rest[1:])
	case "help", "-h", "--help":
		fmt.Fprint(a.Out, usage)
		return nil
	}
	return usageError{fmt.Sprintf("unknown command %q", cmd)}
}

// flags creates a FlagSet with the global flags registered.
func (a *App) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&a.json, "json", false, "JSON output")
	fs.StringVar(&a.dataDir, "data-dir", "", "data directory")
	return fs
}

// parse parses flags allowing them to be interleaved with positionals.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, usageError{fs.Name() + ": " + err.Error()}
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		if args[0] == "--" {
			return append(pos, args[1:]...), nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func (a *App) resolver() platform.PathResolver { return platform.NewResolver(a.GOOS, a.Env) }

// DataDir returns the data dir, validating that it is not inside the
// current project (principle 5: control plane stays outside the workspace).
// The home folder, or one above it, is not a project: the default data dir is
// in it, and a new terminal starts there.
func (a *App) DataDir() (string, error) {
	d := a.dataDir
	if d == "" {
		d = filepath.FromSlash(a.resolver().ThriantaDataDir())
	}
	if d == "" || !filepath.IsAbs(d) {
		return "", fmt.Errorf("cannot determine an absolute data dir (got %q); set --data-dir or THRIANTA_HOME", d)
	}
	d = filepath.Clean(d)
	if strings.ContainsAny(d, "?#\x00") {
		return "", fmt.Errorf("data dir %q contains a character that is not allowed ('?', '#' or NUL)", d)
	}
	if a.Cwd != "" {
		root := projectRoot(a.Cwd)
		if inside(d, root) && !inside(filepath.FromSlash(a.resolver().Home()), root) {
			return "", fmt.Errorf("data dir %s is inside the project %s; the audit log and database must live outside any project or workspace", d, root)
		}
	}
	return d, nil
}

// projectRoot returns the enclosing git work tree of dir, or dir itself.
func projectRoot(dir string) string {
	d := filepath.Clean(dir)
	home, _ := os.UserHomeDir()
	for {
		if d != filepath.Clean(home) {
			if _, err := os.Stat(filepath.Join(d, ".git")); err == nil {
				return d
			}
		}
		parent := filepath.Dir(d)
		if parent == d {
			return filepath.Clean(dir)
		}
		d = parent
	}
}

func inside(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func (a *App) open() error {
	if a.st != nil {
		return nil
	}
	d, err := a.DataDir()
	if err != nil {
		return err
	}
	if err := secureDataDir(d); err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(d, "thrianta.db"))
	if err != nil {
		return err
	}
	l, err := audit.Open(filepath.Join(d, "audit.jsonl"), st)
	if err != nil {
		st.Close()
		return fmt.Errorf("%w (run 'thrianta audit verify')", err)
	}
	a.st, a.log = st, l
	return nil
}

// openStoreOnly opens the database without the audit log (for audit verify,
// which must work even when the log is broken).
func (a *App) openStoreOnly() (string, error) {
	d, err := a.DataDir()
	if err != nil {
		return "", err
	}
	if err := secureDataDir(d); err != nil {
		return "", err
	}
	st, err := store.Open(filepath.Join(d, "thrianta.db"))
	if err != nil {
		return "", err
	}
	a.st = st
	return d, nil
}

func (a *App) close() {
	if a.log != nil {
		a.log.Close()
		a.log = nil
	}
	if a.st != nil {
		a.st.Close()
		a.st = nil
	}
}

// Actor identifies who performed an action.
func (a *App) Actor() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return "user:" + u.Username
	}
	if n := a.Env["USER"]; n != "" {
		return "user:" + n
	}
	return "user:unknown"
}

func (a *App) printJSON(v any) error {
	enc := json.NewEncoder(a.Out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func (a *App) cmdAuditVerify(args []string) error {
	fs := a.flags("audit verify")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	d, err := a.openStoreOnly()
	if err != nil {
		return err
	}
	res := audit.VerifyWithHead(filepath.Join(d, "audit.jsonl"), a.st)
	if a.json {
		if err := a.printJSON(res); err != nil {
			return err
		}
	} else if res.OK {
		fmt.Fprintf(a.Out, "audit log OK: %d records, head %s\n  %s\n", res.Records, short(res.Head), res.Path)
	}
	if !res.OK {
		if !a.json {
			fmt.Fprintf(a.Out, "audit log FAILED verification: %s\n  file: %d records, head %s\n  database: %d records, head %s\n", res.Error, res.Records, short(res.Head), res.DBRecords, short(res.DBHead))
		}
		return errors.New("audit verification failed")
	}
	return nil
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	if h == "" {
		return "-"
	}
	return h
}

func sortedKeys[M ~map[string]V, V any](m M) []string {
	k := make([]string, 0, len(m))
	for s := range m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}

var _ = fsview.Clean
