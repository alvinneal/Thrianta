package cli

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/redact"
	"github.com/alvinneal/Thrianta/internal/watch"
)

// What a person can change on the page, besides stopping all agents: mark a
// problem as checked, and make the right of a tool stricter. More rights are
// given in the terminal only, so that a stolen page cannot do it.

const (
	checkedFile = "checked.json" // key of a problem: when it was checked
	checkedFor  = 30 * day       // for a problem without actions, which would not come back by itself
	noteLimit   = 20000          // characters of a note on the page
)

type (
	pageTool struct {
		Name   string `json:"name"`
		Server string `json:"server"` // empty: a tool of the agent itself
		Tool   string `json:"tool"`
		Right  string `json:"right"` // that a person set: allow, ask, block or nothing
		Words  string `json:"words"`
		Asks   bool   `json:"asks"` // the next use gets a question, whatever it is
		Uses   int    `json:"uses"`
		Last   int64  `json:"last"`
	}
	pageNote struct {
		File      string `json:"file"`
		Name      string `json:"name"`
		Project   string `json:"project"`
		Version   int    `json:"version"` // for: thrianta memory confirm N
		Versions  int    `json:"versions"`
		Confirmed bool   `json:"confirmed"`
		By        string `json:"by"`
		Warn      string `json:"warn"`
		Changed   int64  `json:"changed"`
		Ends      int64  `json:"ends"` // the first part of it; 0: it stays
		Text      string `json:"text"`
	}
)

// key names a problem as it is now. If it happens again, it has another one. It
// is empty for what has to be repaired and not only looked at.
func (x problem) key() string {
	if x.Label == "Stopped" || len(x.Actions) == 0 && (x.Urgent || x.Label == "Changed agent") {
		return ""
	}
	newest := -1
	if len(x.Actions) > 0 {
		newest = x.Actions[0]
	}
	h := sha256.Sum256(fmt.Appendf(nil, "%q %q %q %d", x.Label, x.Title, x.Part, newest))
	return hex.EncodeToString(h[:16])
}

func readChecked(dir string) map[string]time.Time {
	m := map[string]time.Time{}
	if b, err := os.ReadFile(filepath.Join(dir, checkedFile)); err != nil || json.Unmarshal(b, &m) != nil || m == nil {
		return map[string]time.Time{} // then everything is shown
	}
	return m
}

func (p *dashboard) markChecked(dir string, now time.Time) {
	m := readChecked(dir)
	for i := range p.Problems {
		x := &p.Problems[i]
		x.Key = x.key()
		t, ok := m[x.Key]
		x.Checked = ok && x.Key != "" && (len(x.Actions) > 0 || now.Sub(t) < checkedFor)
	}
}

func (a *App) setChecked(dir string, p *dashboard, key string, on bool) error {
	i := slices.IndexFunc(p.Problems, func(x problem) bool { return x.Key == key && key != "" })
	if i < 0 {
		return errors.New("this problem has changed just now, so look at it again")
	}
	m, old := map[string]time.Time{}, readChecked(dir)
	for _, x := range p.Problems { // the others are over
		if t, ok := old[x.Key]; ok {
			m[x.Key] = t
		}
	}
	what := "Checked"
	if m[key] = time.Now().UTC(); !on {
		what = "Not checked"
		delete(m, key)
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if err := replaceFile(filepath.Join(dir, checkedFile), b); err != nil {
		return err
	}
	a.byPerson(what + ": " + p.Problems[i].Title)
	return nil
}

func (a *App) byPerson(what string) {
	if note := a.record(contracts.Event{Actor: byYou + ":-", Action: actionRan, Resource: what, Decision: contracts.DecisionNone}); note != "" {
		fmt.Fprintln(a.Err, note)
	}
}

var strictness = map[string]int{rightAsk: 1, rightBlock: 2}

// tighten is setTools for the page: only for what is on it, and only stricter.
func (a *App) tighten(p *dashboard, name, right string) error {
	if !slices.ContainsFunc(p.Tools, func(t pageTool) bool { return t.Name == name || t.Server != "" && "mcp__"+t.Server == name }) {
		return errors.New("there is no such tool on the page")
	}
	file, rights, err := a.toolRights()
	if err != nil {
		return err
	}
	if strictness[right] <= strictness[rightOf(rights, name)] {
		return errors.New("the page can only make this stricter. To allow more, use the terminal: thrianta tools")
	}
	return a.setTools(file, rights, []string{name}, right)
}

func (p *dashboard) tools(a *App, dir string) error {
	_, rights, err := a.toolRights()
	if err != nil {
		return err
	}
	known, err := a.knownTools(dir)
	if err != nil {
		return err
	}
	m := map[string]*pageTool{}
	add := func(name string) *pageTool {
		if m[name] == nil {
			m[name] = &pageTool{Name: name, Tool: name}
			if s, ok := strings.CutPrefix(name, "mcp__"); ok {
				m[name].Server, m[name].Tool, _ = strings.Cut(s, "__")
			}
		}
		return m[name]
	}
	for _, n := range slices.Concat(ownTools, known) {
		add(n)
	}
	for n := range rights {
		add(n)
	}
	for _, x := range p.Actions { // the newest first
		name, _, _ := strings.Cut(x.Action, ":")
		if m[name] == nil && (!strings.HasPrefix(name, "mcp__") || strings.HasPrefix(name, "mcp__ccd_") || !toolName.MatchString(name)) {
			continue // servers of the desktop app get no questions
		}
		t := add(name)
		t.Uses++
		t.Last = max(t.Last, x.Unix)
	}
	for _, t := range m {
		t.Right = rightOf(rights, t.Name)
		switch t.Words = rightWords(t.Right, t.Name); {
		case t.Tool == "" && t.Server != "" && t.Right != "":
			t.Words = "the whole server: " + t.Words
		case t.Right == "" && t.Server != "" && !watch.Risky(t.Name) && !slices.Contains(known, t.Name):
			t.Words = "a question at its next use"
		case t.Right == "" && t.Server != "" && !watch.Risky(t.Name):
			t.Words = "runs without a question, you allowed it once"
		}
		t.Asks = t.Right == rightAsk || t.Right == "" && t.Server != "" && t.Tool != "" && (watch.Risky(t.Name) || !slices.Contains(known, t.Name))
		p.Tools = append(p.Tools, *t)
	}
	slices.SortFunc(p.Tools, func(x, y pageTool) int {
		return cmp.Or(strings.Compare(x.Server, y.Server), cmp.Compare(y.Uses, x.Uses), strings.Compare(x.Tool, y.Tool))
	})
	return nil
}

// notes are the files of the agent's memory as they were seen last.
func (p *dashboard) notes(m *memoryStore, home string, tilde func(string) string) {
	number, all := map[string]int{}, map[string]int{}
	for i, x := range m.versions {
		number[x.File] = i + 1
		all[x.File]++
	}
	for f, n := range number {
		x := m.versions[n-1]
		if x.Hash == "" {
			continue
		}
		_, since := m.base(f)
		r := pageNote{File: tilde(f), Name: filepath.Base(f), Project: tilde(filepath.Dir(f)), Version: n, Versions: all[f], Confirmed: len(since) == 0, By: memoryBy(x), Warn: memoryNote(x), Changed: x.Time.Unix()}
		if x.By == byFirst {
			r.By = "not known, it is older than Thrianta here"
		}
		if strings.HasPrefix(f, filepath.Join(home, ".claude")+string(filepath.Separator)) { // notes in a project do not expire
			name, slug := filepath.Base(filepath.Dir(filepath.Dir(f))), slugRE.ReplaceAllString(home, "-")
			if r.Project = strings.TrimPrefix(name, slug+"-"); name == slug {
				r.Project = "Home folder"
			}
			ends, err := m.ends(f)
			if err != nil {
				r.Warn = "its age could not be checked"
			}
			for _, t := range ends {
				if r.Ends == 0 || t.Unix() < r.Ends {
					r.Ends = t.Unix()
				}
			}
		}
		if b, err := m.text(x.Hash); err != nil {
			r.Warn = "the text could not be read"
		} else {
			s := string(b)
			for _, k := range keysIn(s) {
				s = strings.ReplaceAll(s, k, redact.Marker)
			}
			if c := []rune(s); len(c) > noteLimit {
				s = string(c[:noteLimit]) + "\n(shortened)"
			}
			r.Text = s
		}
		p.Notes = append(p.Notes, r)
	}
	slices.SortFunc(p.Notes, func(x, y pageNote) int {
		return cmp.Or(cmp.Compare(y.Changed, x.Changed), strings.Compare(x.File, y.File))
	})
}
