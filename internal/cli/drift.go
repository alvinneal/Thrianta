package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/alvinneal/Thrianta/internal/watch"
)

// Slow changes: nobody notices them, because each day looks like the one before.

const (
	driftTime = 7 * 24 * time.Hour
	driftMin  = 100 // actions in both times, before a share means something
	yesRow    = 20  // questions in a row with the answer "yes"
)

// drift compares the last days with the time before, for each agent, and looks
// at how the person answers.
func drift(l []*actionView, now time.Time) (out []problem) {
	type share struct{ all, failed, asked, stopped int }
	before, lately := map[string]*share{}, map[string]*share{}
	var agents []string
	yes, open := 0, true
	for i := len(l) - 1; i >= 0; i-- {
		v := l[i]
		if v.Agent == byYou || v.Result == "refused" {
			continue
		}
		in := before
		if now.Sub(v.Time) < driftTime {
			in = lately
		}
		if in[v.Agent] == nil {
			in[v.Agent] = &share{}
			if !slices.Contains(agents, v.Agent) {
				agents = append(agents, v.Agent)
			}
		}
		s := in[v.Agent]
		s.all++
		if v.Result == "failed" {
			s.failed++
		}
		if !v.Asked {
			continue
		}
		s.asked++
		ran := v.Result == "ran" || v.Result == "failed"
		if !ran {
			s.stopped++
		}
		if open = open && ran && now.Sub(v.Time) < driftTime; open {
			yes++
		}
	}
	if yes >= yesRow {
		out = append(out, problem{Label: "Slow change", Title: fmt.Sprintf("You said yes to the last %d questions", yes),
			Happened: []string{fmt.Sprintf("Thrianta asked %d times in a row, and each time the action went on.", yes)},
			Why:      "That can be right. But who always says yes does not read the question any more, and then it protects nobody.",
			Do:       []string{"Look at the last ones on the page “Activity”, with the filter “Asked or warned”.", "If they were all harmless, tell us which rule asks too often.", "If you did not read them, read the next ones."}})
	}
	slices.Sort(agents)
	for _, name := range agents {
		o, n := before[name], lately[name]
		if o == nil || n == nil || o.all < driftMin || n.all < driftMin {
			continue
		}
		for _, x := range []struct {
			old, new int
			what     string
		}{{o.failed, n.failed, "end with an error"}, {o.asked, n.asked, "look risky"}, {o.stopped, n.stopped, "are stopped by you"}} {
			was, is := 100*float64(x.old)/float64(o.all), 100*float64(x.new)/float64(n.all)
			if is >= 2*was && is-was >= 5 {
				out = append(out, problem{Label: "Slow change", Title: "More actions of " + agentName(name) + " " + x.what + " than before",
					Happened: []string{fmt.Sprintf("In the last 7 days it was %.0f of 100 actions, and %.0f of 100 before that.", is, was)},
					Why:      "Other work can explain that. But an agent that slowly gets worse, or follows bad notes from earlier sessions, looks like this too.",
					Do:       []string{"Look at the last ones on the page “Activity”.", "Look at what the agent remembers: thrianta memory", "If you find no reason, start a new session."}})
			}
		}
	}
	return out
}

// Rules that need more than the action itself, such as earlier steps.
var needMore = []string{"over-limit", "new-server", "changed-server", "changed-tool", "tool-orders", "new-tool", "tool-ask", "tool-blocked", "agent-changed", "after-orders", "memory-", "agent-memory", "key-", "gives-orders", "not-checked", "sends-secret", "runs-download", "stopped", "look-alike", "maybe-malware", "known-malware", "packages-unchecked"}

type replayed struct {
	Judged  int      `json:"judged"`
	Short   int      `json:"not_judged"` // the log has not all of them
	Looser  []string `json:"looser"`     // it asked then, and would not now
	Tighter []string `json:"tighter"`
}

// replay judges the actions of the last days again, with the rules of now.
// Nothing runs.
func (a *App) replay(now time.Time) (r replayed, err error) {
	d, err := a.hookDir()
	if err != nil {
		return r, err
	}
	l, _, _, err := readActions(d)
	if err != nil {
		return r, err
	}
	seen := map[string]bool{}
	for _, v := range l {
		if now.Sub(v.Time) > driftTime || v.Agent == byYou || v.Result == "refused" {
			continue
		}
		tool, what, _ := strings.Cut(v.Action, ": ")
		key := map[string]string{"Bash": "command", "Monitor": "command", "WebFetch": "url", "Read": "file_path", "Grep": "path", "Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path", "NotebookEdit": "notebook_path"}[tool]
		if key == "" || what == "" || strings.HasSuffix(what, "…") || strings.Contains(what, "<redacted>") {
			r.Short++
			continue
		}
		in, err := json.Marshal(map[string]string{key: what})
		if err != nil {
			return r, err
		}
		w, _, err := watch.Ask(watch.Call{Tool: tool, Input: in, Cwd: v.Folder, Home: a.home()}, watch.Memory{})
		r.Judged++
		asks := err != nil || len(w) > 0
		asked := v.Asked && slices.ContainsFunc(v.Why, func(s string) bool {
			return !slices.ContainsFunc(needMore, func(p string) bool { return strings.HasPrefix(s, p) })
		})
		if show := oneLine(v.Action, 160); asks != v.Asked && !seen[show] {
			if seen[show] = true; asked && !asks {
				r.Looser = append(r.Looser, show)
			} else if asks {
				r.Tighter = append(r.Tighter, show)
			}
		}
	}
	return r, nil
}

func (a *App) cmdReplay(args []string) error {
	fs := a.flags("replay")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{"replay: no arguments expected"}
	}
	r, err := a.replay(time.Now())
	if err != nil {
		return err
	}
	if a.json {
		if err := a.printJSON(r); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(a.Out, "%d actions of the last 7 days were judged again with the rules of now. Nothing ran. %d could not be judged, because the log has only a part of them.\n", r.Judged, r.Short)
		for _, x := range []struct {
			l    []string
			what string
		}{{r.Looser, "Thrianta asked about these, and would not now"}, {r.Tighter, "Thrianta would ask about these now, and did not"}} {
			if len(x.l) > 0 {
				fmt.Fprintf(a.Out, "\n%s (%d):\n", x.what, len(x.l))
				for _, s := range x.l[:min(len(x.l), showLast)] {
					fmt.Fprintln(a.Out, "  "+s)
				}
			}
		}
	}
	if len(r.Looser) > 0 {
		return errors.New("the rules are looser than they were")
	}
	return nil
}
