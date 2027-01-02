package cli

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/alvinneal/Thrianta/internal/audit"
	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/redact"
	"github.com/alvinneal/Thrianta/internal/watch"
)

const (
	actionPlan   = "tool.plan"
	actionRan    = "tool.ran"
	actionFailed = "tool.failed"
	actionPrompt = "user.prompt" // that there was one, not its text

	actionsFile = "actions.jsonl"
	maxResource = 500 // characters
	showLast    = 50
)

// describe says what an action is, without secrets and without the content of
// files and messages.
func describe(e *contracts.Event, name string, c watch.Call, session, id string) {
	var in struct {
		Command  string          `json:"command"`
		FilePath string          `json:"file_path"`
		Notebook string          `json:"notebook_path"`
		Path     string          `json:"path"`
		URL      string          `json:"url"`
		Paths    json.RawMessage `json:"paths"` // of Copilot: one or a list
		Patch    string          `json:"patch"` // of Codex
	}
	what := ""
	if json.Unmarshal(c.Input, &in) == nil {
		switch c.Tool {
		case "Bash", "Monitor":
			// Cut only afterwards: half of a secret is not recognized.
			s, _ := redact.Args([]string{"sh", "-c", in.Command[:min(len(in.Command), 32<<10)]})
			what = s[len(s)-1]
		case "WebFetch":
			what, _ = redact.URL(in.URL)
		case "Read", "Grep", "Write", "Edit", "MultiEdit", "NotebookEdit":
			what = redact.Value(in.FilePath + in.Notebook + in.Path + strings.Trim(string(in.Paths), `"`) + strings.Join(watch.PatchFiles(in.Patch), ", "))
		}
	}
	if r := []rune(strings.ToValidUTF8(what, "?")); len(r) > maxResource {
		what = string(r[:maxResource]) + "…"
	}
	e.ID, e.Workspace = id, c.Cwd
	e.Resource = strings.TrimSuffix(c.Tool+": "+what, ": ")
	e.Actor = name + ":" + sessionName(session)
}

func sessionName(id string) string { return fmt.Sprintf("%.6x", sha256.Sum256([]byte(id))) }

func because(e *contracts.Event, rule, what string) {
	e.Evidence = append(e.Evidence, contracts.Evidence{Scanner: "hook", Fact: rule + ": " + what, Basis: contracts.BasisInferred})
}

// record writes an action into the log. A log that fails stops nothing, but the
// person is told each time.
func (a *App) record(e contracts.Event) (note string) {
	e.SchemaVersion, e.Tenant, e.Time, e.Basis = contracts.EventSchemaVersion, "local", time.Now().UTC(), contracts.BasisObserved
	if e.ID == "" {
		e.ID = "-"
	}
	if e.Actor == "" {
		e.Actor = a.agentName()
	}
	d, err := a.hookDir()
	if err == nil {
		err = secureDataDir(d)
	}
	changed := ""
	if err == nil {
		err = e.Validate()
	}
	if err == nil {
		changed, err = audit.AppendShared(filepath.Join(d, actionsFile), "hook", audit.TypeAction, e)
		if err == nil {
			a.noteOutside(d) // if that fails, "thrianta check" says how far the notes go
		}
	}
	if changed != "" {
		note = "Thrianta: somebody changed or damaged the log of the agent's actions (" + changed + "). The old one is kept, and a new one begins. Look at: thrianta actions"
	}
	if err != nil {
		note = strings.TrimPrefix(note+"\nThrianta could not write to its log: "+err.Error(), "\n")
	}
	return note
}

type actionView struct {
	Time    time.Time `json:"time"`
	Agent   string    `json:"agent"`
	Session string    `json:"session"`
	Action  string    `json:"action"`
	Folder  string    `json:"folder,omitempty"`
	Asked   bool      `json:"asked"`
	Result  string    `json:"result"` // ran, failed, refused, not run, not known
	Why     []string  `json:"why,omitempty"`
}

// readActions puts what the log says before and after an action together.
// before tells about earlier logs, and broken what is wrong with this one.
func readActions(dir string) (l []*actionView, before []string, broken, err error) {
	records, broken := audit.ReadShared(filepath.Join(dir, actionsFile))
	open := map[string]*actionView{}
	for _, r := range records {
		if r.Type != audit.TypeAction {
			var s struct{ Reason, File string }
			json.Unmarshal(r.Payload, &s)
			before = append(before, fmt.Sprintf("%s: a new log began, because %s. The one before: %s", r.Time.Local().Format(time.DateTime), s.Reason, orDash(s.File)))
			continue
		}
		var e contracts.Event
		if err := json.Unmarshal(r.Payload, &e); err != nil {
			return nil, nil, broken, err
		}
		if e.Action == actionPrompt {
			continue
		}
		key := e.Actor + " " + e.ID
		v := open[key]
		if e.Action == actionPlan || v == nil {
			agent, session, _ := strings.Cut(e.Actor, ":")
			v = &actionView{Time: e.Time, Agent: agent, Session: session, Action: e.Resource, Folder: e.Workspace, Asked: e.Decision == contracts.DecisionAsk, Result: "not run"}
			switch {
			case e.Decision == contracts.DecisionDeny:
				v.Result = "refused"
			case e.ID == "-": // nothing says that it ran
				v.Result = "not known"
			default:
				open[key] = v
			}
			l = append(l, v)
		}
		switch e.Action {
		case actionRan:
			v.Result = "ran"
		case actionFailed:
			v.Result = "failed"
		}
		for _, x := range e.Evidence {
			v.Why = append(v.Why, x.Fact)
		}
	}
	return l, before, broken, nil
}

func (a *App) cmdActions(args []string) error {
	fs := a.flags("actions")
	all := fs.Bool("all", false, "also actions without a question or warning")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{"actions: no arguments expected"}
	}
	d, err := a.hookDir()
	if err != nil {
		return err
	}
	l, before, broken, err := readActions(d)
	if err != nil {
		return err
	}
	total, asked := len(l), 0
	var show []*actionView
	for _, v := range l {
		if v.Asked {
			asked++
		}
		if *all || v.Asked || len(v.Why) > 0 {
			show = append(show, v)
		}
	}
	if a.json {
		out := map[string]any{"ok": broken == nil, "actions": show, "earlier": before}
		if broken != nil {
			out["error"] = broken.Error()
		}
		if err := a.printJSON(out); err != nil {
			return err
		}
	} else {
		for _, s := range before {
			fmt.Fprintln(a.Out, s)
		}
		fmt.Fprintf(a.Out, "%d actions, %d of them with a question\n", total, asked)
		if n := len(show) - showLast; n > 0 {
			fmt.Fprintf(a.Out, "The last %d; %d earlier ones are in --json\n", showLast, n)
			show = show[n:]
		}
		if len(show) > 0 {
			w := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "\nTIME\tASKED\tRESULT\tACTION\tWHY")
			for _, v := range show {
				q := "no"
				if v.Asked {
					q = "yes"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", v.Time.Local().Format("Jan 02 15:04"), q, v.Result, oneLine(v.Action, 70), oneLine(strings.Join(v.Why, "; "), 90))
			}
			w.Flush()
			fmt.Fprintln(a.Out, "\nnot run: you or the agent refused it, or it still waits for you, or the session ended")
		}
	}
	if broken != nil {
		return errors.Join(errors.New("the log is not as it was written"), broken)
	}
	return nil
}

func oneLine(s string, n int) string {
	r := []rune(strings.Join(strings.Fields(s), " "))
	if len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return string(r)
}
