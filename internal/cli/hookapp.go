package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/redact"
	"github.com/alvinneal/Thrianta/internal/watch"
)

// With --app, the desktop app asks the person, and not the agent in its terminal.
// The app listens in the data folder, which only the user can open. If it does not
// run, or ends, the agent asks as it does without it.
//
// "Allow" in the app only takes the question of Thrianta away. The agent then
// decides as if Thrianta had said nothing, so whoever speaks for the app cannot
// give an agent more than the agent's own rules do.

const (
	appSocket = "app.sock"
	appShows  = 20000 // characters
	appWait   = 600   // seconds: "timeout" in the settings
)

// Questions wait for each other in the app, so this is longer than the two minutes
// that it gives to each. With answerWithin it is shorter than appWait. Changed by a test.
var appWithin = 580 * time.Second

type appQuestion struct {
	Agent   string `json:"agent"`
	Project string `json:"project"`
	Title   string `json:"title"`
	What    string `json:"what"`
	Kind    string `json:"kind"` // file, host or program
	Why     string `json:"why"`
	Rule    string `json:"rule"`
	Once    string `json:"once"`
	Task    string `json:"task"`
	Key     string `json:"key"` // what "for this task" is about
}

// askApp returns once, task, deny or late, or nothing if the app cannot ask.
func (a *App) askApp(why string, log *contracts.Event) string {
	d, err := a.hookDir()
	if err != nil || a.call.Tool == "" {
		return ""
	}
	c, err := net.DialTimeout("unix", filepath.Join(d, appSocket), time.Second)
	if err != nil {
		return ""
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(appWithin))
	var answer struct{ Answer string }
	if json.NewEncoder(c).Encode(a.questionForApp(why, log)) != nil {
		return ""
	}
	if err := json.NewDecoder(c).Decode(&answer); err != nil {
		if e, ok := err.(net.Error); ok && e.Timeout() {
			return "late"
		}
		return ""
	}
	switch answer.Answer {
	case "once", "task", "deny", "late":
		return answer.Answer
	}
	return ""
}

func (a *App) questionForApp(why string, log *contracts.Event) appQuestion {
	var in struct {
		Command  string   `json:"command"`
		FilePath string   `json:"file_path"`
		Notebook string   `json:"notebook_path"`
		Path     string   `json:"path"`
		URL      string   `json:"url"`
		URLs     []string `json:"urls"` // of Gemini CLI: the others
		Content  string   `json:"content"`
		Old      string   `json:"old_string"`
		New      string   `json:"new_string"`
		Source   string   `json:"new_source"`
		Patch    string   `json:"patch"` // of Codex
	}
	json.Unmarshal(a.call.Input, &in)
	agent := agentName(a.agentName())
	file := in.FilePath + in.Notebook + in.Path
	q := appQuestion{Agent: agent, Project: a.call.Cwd, Kind: "program", Once: "Only this one time"}
	same := string(a.call.Input)
	switch tool := a.call.Tool; tool {
	case "Bash", "Monitor":
		q.Title, q.What, q.Task = "run a command", in.Command, "The same command again, for the same reason"
		same = in.Command
	case "WebFetch":
		q.Kind, q.Title, q.What, q.Task = "host", "open a web page", in.URL, "The same address again, for the same reason"
		if len(in.URLs) > 0 {
			q.What = strings.Join(append([]string{in.URL}, in.URLs...), "\n")
		}
		same = q.What
	case "Read", "Grep":
		q.Kind, q.Title, q.What, q.Task = "file", "read a file", file, "This file again, for the same reason"
		same = file
	case "Write", "Edit", "MultiEdit", "NotebookEdit":
		q.Kind, q.Title, q.What, q.Task = "file", "change a file", file, "Every change to this file, for the same reason"
		same = file
		if in.Patch != "" {
			file = strings.Join(watch.PatchFiles(in.Patch), ", ")
			q.What, same = file+"\n\n"+in.Patch, file
			q.Task = "Every change to these files, for the same reason"
		}
		if in.Old != "" {
			q.What += "\n\nTakes out:\n" + in.Old
		}
		if s := in.Content + in.New + in.Source; s != "" {
			q.What += "\n\nWrites:\n" + s
		}
	default:
		q.Title, q.Task = "use "+oneLine(tool, 80), "The same use again, for the same reason"
	}
	if same == "" || q.What == "" { // not what was expected, so all of it
		same = string(a.call.Input)
		var b bytes.Buffer
		if json.Indent(&b, a.call.Input, "", "  ") != nil {
			b.WriteString(same)
		}
		q.What = b.String()
	}
	q.Title = agent + " wants to " + q.Title
	q.Task += ", until this session ends"

	whole := len(q.What)
	q.What = q.What[:min(whole, 4*appShows)] // redacting takes time
	clean, _ := redact.Args([]string{"sh", "-c", q.What})
	q.What = strings.ToValidUTF8(clean[2], "?")
	if r := []rune(q.What); len(r) > appShows || whole > 4*appShows {
		q.What = string(r[:min(len(r), appShows)]) + "\n\n… and more, which is too long to show here."
	}

	h := sha256.New()
	put := func(s string) { fmt.Fprintf(h, "%d %s", len(s), s) }
	put(a.session)
	put(a.call.Cwd)
	put(a.call.Tool)
	put(same)
	for i, e := range log.Evidence {
		put(e.Fact)
		if i == 0 {
			_, fact, _ := strings.Cut(e.Fact, ": ")
			q.Why = "It " + fact + "."
		}
	}
	if q.Why == "" {
		q.Why = "Thrianta could not check it."
	}
	if a.session != "" {
		q.Key = fmt.Sprintf("%x", h.Sum(nil))
	}
	q.Rule = strings.TrimPrefix(strings.TrimPrefix(why, "🟥 HIGH RISK 🟥\n"), "🟨 Please check\n")
	return q
}
