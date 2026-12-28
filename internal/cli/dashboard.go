package cli

import (
	"cmp"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/alvinneal/Thrianta/internal/audit"
	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/discovery/registry"
	"github.com/alvinneal/Thrianta/internal/inventory"
	"github.com/alvinneal/Thrianta/internal/store"
)

const (
	maxRows = 2000 // of each table
	recent  = 7 * 24 * time.Hour
	onPage  = "Jan 2, 15:04"
)

type (
	// A problem answers: what happened, where exactly, why it matters, what to do.
	problem struct {
		Label    string   `json:"label"`
		Title    string   `json:"title"`
		When     string   `json:"when"`
		Part     string   `json:"part"`
		Why      string   `json:"why"`
		Urgent   bool     `json:"urgent"`
		Happened []string `json:"happened"`
		Do       []string `json:"do"`
		Actions  []int    `json:"actions"` // their IDs, the newest first
		Node     string   `json:"node"`    // on the map
		Key      string   `json:"key"`     // to mark it as checked; empty: that is not possible
		Checked  bool     `json:"checked"`
	}
	pageAction struct {
		ID       int      `json:"id"` // stays the same while the log grows
		Unix     int64    `json:"t"`
		Agent    string   `json:"agent"`
		Session  string   `json:"session"`
		Lane     string   `json:"lane"`
		Did      string   `json:"did"`
		With     string   `json:"with"`
		Action   string   `json:"action"`
		Folder   string   `json:"folder"`
		Outcome  string   `json:"outcome"`
		Refused  bool     `json:"-"`
		Marked   bool     `json:"marked"` // Thrianta asked or warned
		Why      []string `json:"why"`
		Programs []string `json:"programs"`
		Sites    []string `json:"sites"`
	}
	// A node of the map: an agent, or something that agents can reach.
	node struct {
		ID     string      `json:"id"` // stays the same while the log grows
		Name   string      `json:"name"`
		Column int         `json:"column"`
		Kind   string      `json:"kind"`
		Status string      `json:"status"`
		On     bool        `json:"on"`
		Facts  [][2]string `json:"facts"`
	}
	pageChange struct {
		When   string `json:"when"`
		Mark   string `json:"mark"`
		Text   string `json:"text"`
		Detail string `json:"detail"`
		at     time.Time
	}
	blindSpot struct {
		Name   string `json:"name"`
		Reason string `json:"reason"`
		Partly bool   `json:"partly"`
	}
)

// dashboard is the data that the page gets.
type dashboard struct {
	Unix     int64        `json:"made"`
	Scan     string       `json:"scan"`
	Paused   string       `json:"paused"` // since when all agents are stopped
	Older    int          `json:"older"`  // actions that are not on the page
	Problems []problem    `json:"problems"`
	Actions  []pageAction `json:"actions"`
	Nodes    []node       `json:"nodes"`
	Links    [][2]string  `json:"links"`
	Changes  []pageChange `json:"changes"`
	Blind    []blindSpot  `json:"blind"`
	Complete int          `json:"complete"`
	Tools    []pageTool   `json:"tools"`
	Notes    []pageNote   `json:"notes"`
}

// dashboard collects what the page shows.
func (a *App) dashboard(dir string, now time.Time) (*dashboard, error) {
	p := &dashboard{Unix: now.Unix()}
	add := func(x problem) { p.Problems = append(p.Problems, x) }

	// The logs.
	if r := audit.VerifyWithHead(filepath.Join(dir, "audit.jsonl"), a.st); !r.OK {
		add(changedLog("The log of your scans", r.Error, filepath.Join(dir, "audit.jsonl")))
	}
	l, before, broken, err := readActions(dir)
	if err != nil && broken == nil {
		broken = err
	}
	if broken != nil {
		add(changedLog("The log of what agents did", broken.Error(), filepath.Join(dir, actionsFile)))
	}
	for _, s := range before {
		add(changedLog("An earlier log of what agents did", s, ""))
	}
	p.actions(l, now)
	if x := a.paused(); x != nil {
		p.Paused = x.Time.Local().Format(onPage)
		q := problem{Label: "Stopped", Urgent: true, Title: "You stopped all agents", When: p.Paused, Part: x.Why, Happened: []string{"Since then, Thrianta refuses every new action of an agent. The last actions before that are below."},
			Why: "Something looked suspicious to you. Find out what it was before you let them go on.",
			Do:  []string{"Read the actions below, the newest first.", "End the session that did it, and undo what you do not want.", "If a key was read, replace it.", "Then run: thrianta resume"}}
		for _, y := range p.Actions {
			if y.Agent != agentName(byYou) && !y.Refused && time.Unix(y.Unix, 0).Before(x.Time.Add(time.Second)) && len(q.Actions) < 20 {
				q.Actions = append(q.Actions, y.ID)
			}
		}
		add(q)
	}
	if c, err := a.readCheck(); err != nil || len(c.Changed)+len(c.Failed) > 0 {
		x := problem{Label: "Changed agent", Title: "Your agents are not as you approved them", Urgent: len(c.Failed) > 0, Part: strings.Join(append(c.Failed, c.Changed...), "\n"),
			Happened: []string{"Thrianta compares the programs, settings, skills, plugins and servers of your agents with what you approved. These are different."},
			Why:      "All of them decide what an agent does in every project. An update can explain a change, and so can an attack.",
			Do:       []string{"If you know why each of them changed, run: thrianta check --accept", "If not, run: thrianta pause, and look at what changed."}}
		if err != nil {
			x.Part = "The file with what you approved cannot be read."
		} else {
			x.When = c.Last.Local().Format(onPage)
		}
		if len(c.Failed) > 0 {
			x.Title = "Thrianta did not ask about a dangerous test action"
		}
		add(x)
	} else if c.Parts == nil && len(l) > 0 {
		add(problem{Label: "Set up", Title: "You have not approved your agents yet", Part: "thrianta check --accept",
			Happened: []string{"Without that, Thrianta cannot notice when a program, a skill, a plugin or a setting of an agent is changed."},
			Why:      "Whoever changes these steers your agents in every project.", Do: []string{"Run “thrianta check” to see what there is.", "If you trust it, run the line above."}})
	}
	for _, f := range a.switchedOff() {
		add(problem{Label: "Changed agent", Urgent: true, Title: "Thrianta is switched off for Claude Code", Part: f,
			Happened: []string{"This file has “disableAllHooks”. Where it applies, Claude Code does not ask Thrianta about anything."},
			Why:      "A project can bring such a file with it, and then an agent works there without any protection.",
			Do:       []string{"Remove that line, if you did not add it yourself.", "Look at what agents did in that folder."}})
	}
	for _, x := range append(unusual(l, now), drift(l, now)...) {
		add(x)
	}

	// The inventory.
	inv, err := a.st.Current()
	if err != nil {
		return nil, err
	}
	v := newView(inv)
	p.entities(v)
	for _, e := range inv.Entities {
		if e.Attributes.Unpinned {
			add(unpinned(v, e))
		}
	}
	scans, err := a.st.Scans()
	if err != nil {
		return nil, err
	}
	times := map[string]time.Time{}
	for _, s := range scans {
		times[s.ID] = s.Started
	}
	changes, err := a.st.Changes("")
	if err != nil {
		return nil, err
	}
	slices.Reverse(changes)
	seen := map[string]int{} // several agents can have the same server
	for _, c := range changes {
		if inventory.IsRuntime(c) || len(p.Changes) == maxRows {
			continue
		}
		day := times[c.ScanID].Local().Format(onPage)
		x := changeOf(c)
		x.When, x.at = day, times[c.ScanID]
		p.Changes = append(p.Changes, x)

		e, ok := v.byID[c.EntityID]
		if !ok || c.Type != contracts.ChangeAdded || now.Sub(times[c.ScanID]) >= recent || c.Kind != contracts.KindAgent && c.Kind != contracts.KindMCPServer {
			continue
		}
		n := newcomer(v, e, day)
		if i, ok := seen[n.Title]; ok {
			p.Problems[i].Happened = append(p.Problems[i].Happened, n.Happened[1:]...)
			continue
		}
		seen[n.Title] = len(p.Problems)
		add(n)
	}
	if m, err := a.memoryStore(); err == nil {
		p.notes(m, a.home(), v.tilde)
		for i, x := range m.versions {
			if x.By == byFirst {
				continue
			}
			c := pageChange{When: x.Time.Local().Format(onPage), Mark: "changed", Text: "The agent's memory was changed", Detail: fmt.Sprintf("Version %d of %s, by: %s", i+1, v.tilde(x.File), memoryBy(x)), at: x.Time}
			if x.Hash == "" {
				c.Mark, c.Text = "gone", "A file of the agent's memory was deleted"
			}
			if n := memoryNote(x); n != "" {
				c.Detail += " (" + n + ")"
			}
			p.Changes = append(p.Changes, c)
		}
		slices.SortStableFunc(p.Changes, func(x, y pageChange) int { return y.at.Compare(x.at) })
	}
	if sc, err := a.st.LatestCompleteScan(); errors.Is(err, store.ErrNotFound) {
		add(problem{Label: "Set up", Title: "This computer was not scanned yet", Happened: []string{"Thrianta does not know which agents, servers and keys are on this computer."},
			Why: "New or changed agents would go unnoticed.", Do: []string{"Run: thrianta scan", "Then run: thrianta dashboard"}})
	} else if err != nil {
		return nil, err
	} else {
		p.Scan = sc.Started.Local().Format(onPage)
		if days := int(now.Sub(sc.Started).Hours() / 24); days >= 7 {
			add(problem{Label: "Set up", Title: fmt.Sprintf("The last scan is %d days old", days), Happened: []string{"The scan of " + p.Scan + " is the newest one."},
				Why: "Agents and servers that were added since then are missing on this page.", Do: []string{"Run: thrianta scan", "Then run: thrianta dashboard"}})
		}
		cov, err := a.st.Coverage(sc.ID)
		if err != nil {
			return nil, err
		}
		p.blind(cov)
	}
	if len(l) == 0 && broken == nil {
		add(problem{Label: "Set up", Title: "Agents are not being watched yet", Happened: []string{"The hook has not recorded any action."},
			Why: "Without it, nothing asks you before an agent does something risky, and this page cannot say what agents did.",
			Do:  []string{"Run: thrianta hook --settings", "Follow the steps that it prints."}})
	}

	if slices.ContainsFunc(l, func(v *actionView) bool { return v.Agent == "claude-code" }) && a.takesMessages() {
		add(problem{Label: "Set up", Title: "Other programs can send messages to Claude Code", Part: `"` + inbound + `": "refuse"`,
			Happened: []string{"Claude Code takes messages from your other sessions. On a Mac and on Linux, every program that runs as you can send one too, and can pretend to be another session."},
			Why:      "Claude is told that such a message is not from you, but also that it is likely meant for you, and can follow it.",
			Do:       []string{"Add the line above to ~/.claude/settings.json.", "If you want your sessions to talk to each other, leave it as it is and know the risk."}})
	}

	if err := p.tools(a, dir); err != nil {
		add(problem{Label: "Files of Thrianta", Urgent: true, Title: "The rights of the tools cannot be read", Part: err.Error(),
			Happened: []string{"Until this is repaired, Thrianta asks about each tool."}, Why: "Somebody may have changed the file so that a blocked tool can run.",
			Do: []string{"Look at " + rightsFile + " in the data folder of Thrianta. If you cannot repair it, delete it and set the rights again with: thrianta tools"}})
	}

	rank := func(x problem) int {
		switch {
		case x.Label == "Stopped":
			return -1
		case x.Urgent:
			return 0
		case x.Label == "Set up":
			return 2
		}
		return 1
	}
	slices.SortStableFunc(p.Problems, func(x, y problem) int { return cmp.Compare(rank(x), rank(y)) })
	p.markChecked(dir, now)
	return p, nil
}

// takesMessages reports whether other programs can write to a running session of
// Claude Code. A project cannot undo a "refuse" in the settings of the user.
func (a *App) takesMessages() bool {
	d := a.Env["CLAUDE_CONFIG_DIR"]
	if d == "" {
		d = filepath.Join(a.home(), ".claude")
	}
	m, err := readSettings(filepath.Join(d, "settings.json"))
	return err != nil || string(m[inbound]) != `"refuse"`
}

// actions fills the list of actions, and the problems that come from them.
func (p *dashboard) actions(l []*actionView, now time.Time) {
	p.Older = max(0, len(l)-maxRows)
	l = l[p.Older:]
	home := newView(contracts.Inventory{})
	seen := map[string]int{}
	for i := len(l) - 1; i >= 0; i-- {
		v := l[i]
		r := pageAction{ID: p.Older + i, Unix: v.Time.Unix(), Agent: agentName(v.Agent), Session: v.Session, Lane: lane(v.Action), Action: v.Action, Folder: home.tilde(v.Folder),
			Outcome: outcome(v), Refused: v.Result == "refused", Marked: v.Asked || len(v.Why) > 0, Programs: programs(v.Action), Sites: sites(v.Action)}
		r.Did, r.With = said(v.Action)
		rule := ""
		for _, w := range v.Why {
			w := readReason(w)
			r.Why = appendOnce(r.Why, w.text())
			if rule == "" || w.rule == "gives-orders" {
				rule = w.rule
			}
		}
		p.Actions = append(p.Actions, r)

		went := v.Result == "ran" || v.Result == "failed"
		if now.Sub(v.Time) > recent || rule != "gives-orders" && rule != "key-shown" && !strings.HasPrefix(rule, "memory-") && !(v.Asked && went && rule != "") {
			continue
		}
		x := fromAction(v, r)
		j, ok := seen[x.Title]
		if !ok {
			j = len(p.Problems)
			seen[x.Title] = j
			p.Problems = append(p.Problems, x)
		}
		p.Problems[j].Actions = append(p.Problems[j].Actions, r.ID)
	}
	for i := range p.Problems {
		if q := &p.Problems[i]; len(q.Actions) > 1 {
			q.Happened = append(q.Happened, fmt.Sprintf("This happened %d times in the last 7 days. The latest one is shown.", len(q.Actions)))
		}
	}
}

const usual = 200 // actions in a folder, before something can be unusual there

// unusual finds sites and connected servers that agents used in a folder for the
// first time, after they had worked there for a while without them.
// ponytail: compares names only; the order of actions would say more, but needs
// a long log to be right.
func unusual(l []*actionView, now time.Time) (out []problem) {
	done, known, found := map[string]int{}, map[string]bool{}, map[string][]string{}
	var folders []string
	for _, v := range l {
		if done[v.Folder]++; v.Result != "ran" && v.Result != "failed" {
			continue
		}
		names := sites(v.Action)
		if s, ok := strings.CutPrefix(v.Action, "mcp__"); ok {
			s, _, _ = strings.Cut(s, "__")
			names = append(names, "server "+s)
		}
		for _, n := range names {
			if k := v.Folder + "\x00" + n; !known[k] && n != "localhost" && n != "127.0.0.1" {
				if known[k] = true; done[v.Folder] > usual && now.Sub(v.Time) < 24*time.Hour {
					if found[v.Folder] == nil {
						folders = append(folders, v.Folder)
					}
					found[v.Folder] = append(found[v.Folder], n)
				}
			}
		}
	}
	home := newView(contracts.Inventory{})
	for _, f := range folders {
		n, more := found[f], ""
		if len(n) > 10 {
			n, more = n[:10], fmt.Sprintf(" and %d more", len(n)-10)
		}
		out = append(out, problem{Label: "Unusual", Title: "Something new in what agents do in " + home.tilde(f), Part: strings.Join(n, ", ") + more,
			Happened: []string{fmt.Sprintf("In the last 24 hours, these sites or connected servers were in the actions here for the first time, after %d others without them. A command can also only mention a site, without going there.", usual)},
			Why:      "A new task can explain that. But an agent that follows somebody else's orders also goes to places that it did not need before.",
			Do:       []string{"If you know these names, there is nothing to do.", "If not, search for the name on the page “Activity” to see what was done there.", "If it looks wrong, run: thrianta pause"}})
	}
	return out
}

func outcome(v *actionView) string {
	switch {
	case v.Result == "refused" || v.Result == "not run":
		return "Did not run"
	case v.Asked && (v.Result == "ran" || v.Result == "failed"):
		return "Ran after a question"
	case v.Result == "failed":
		return "Ended with an error"
	case v.Result == "ran":
		return "Ran"
	}
	return "Result not known"
}

// lane is the kind of an action.
func lane(action string) string {
	tool, _, _ := strings.Cut(action, ": ")
	switch tool {
	case "Bash", "Monitor", "bash":
		return "Commands"
	case "Read", "Grep", "Glob", "view":
		return "Reading files"
	case "Write", "Edit", "MultiEdit", "NotebookEdit", "create", "edit", "Memory":
		return "Changing files"
	case "WebFetch", "WebSearch", "web_fetch":
		return "Web"
	}
	if strings.HasPrefix(tool, "mcp__") {
		return "Connected servers"
	}
	return "Other tools"
}

var (
	quoted   = regexp.MustCompile(`'[^']*'|"[^"]*"`)
	joints   = regexp.MustCompile(`&&|[;|&(]`)
	setsVar  = regexp.MustCompile(`^\w+=`)
	program  = regexp.MustCompile(`^[A-Za-z][\w.+-]*$`)
	address  = regexp.MustCompile(`https?://(?:[^/\s@"']*@)?([\w.-]+)`)
	shellWay = strings.Fields("! if then else elif fi for while until do done case esac in time exec command builtin nohup env sudo")
	noWork   = strings.Fields("cd echo printf export set unset local source wait exit return true false test read shift trap")
)

// programs lists what a command starts.
// ponytail: a guess from the shortened text of the log, good enough to count
// with; the hook itself reads commands with a real parser.
func programs(action string) (l []string) {
	text, ok := strings.CutPrefix(action, "Bash: ")
	if !ok {
		return nil
	}
	text, _, _ = strings.Cut(text, "<<")
	for _, part := range joints.Split(quoted.ReplaceAllString(text, "Q"), -1) {
		words := strings.Fields(part)
		if len(words) > 0 && words[0] == "for" {
			continue // names and values, no program
		}
		for len(words) > 0 && (setsVar.MatchString(words[0]) || slices.Contains(shellWay, words[0])) {
			words = words[1:]
		}
		if len(words) == 0 {
			continue
		}
		name := words[0][strings.LastIndex(words[0], "/")+1:]
		if program.MatchString(name) && name != "Q" && !slices.Contains(noWork, name) {
			l = appendOnce(l, name)
		}
	}
	return l
}

func sites(action string) (l []string) {
	for _, m := range address.FindAllStringSubmatch(action, -1) {
		l = appendOnce(l, strings.ToLower(m[1]))
	}
	return l
}

// entities fills the map: agents, and the servers, services and keys they reach.
func (p *dashboard) entities(v *view) {
	placed := map[string]bool{}
	var agents []string
	place := func(e contracts.Entity, column int, kind string) {
		if placed[e.ID] {
			return
		}
		placed[e.ID] = true
		n := node{ID: e.ID, Name: e.Name, Column: column, Kind: kind, Status: statusWord(e), On: e.Status == contracts.StatusRunning}
		fact := func(name, value string) {
			if value != "" && value != "-" {
				n.Facts = append(n.Facts, [2]string{name, value})
			}
		}
		fact("Version", e.Version)
		switch e.Kind {
		case contracts.KindMCPServer:
			fact("Used by", v.usedBy(e))
			fact("Runs", v.runs(e))
			fact("Note", v.notes(e))
		case contracts.KindCredentialRef:
			fact("Open to", v.usedBy(e))
			fact("Kept in", v.where(e))
		default:
			fact("Found", v.where(e))
		}
		p.Nodes = append(p.Nodes, n)
	}
	for _, s := range []struct {
		title, kind string
		column      int
	}{{"AGENTS", "Agent", 0}, {"EDITORS WITH AI", "Editor with AI", 0}, {"MCP SERVERS", "Connected server", 1}, {"INTEGRATIONS", "Service", 2}, {"CREDENTIALS", "Key or login", 2}} {
		var list []contracts.Entity
		for _, sec := range sections {
			for _, e := range v.inv.Entities {
				if sec.title == s.title && sec.member(e) {
					list = append(list, e)
				}
			}
		}
		sortEntities(list)
		for _, e := range list {
			place(e, s.column, s.kind)
			if s.kind == "Agent" {
				agents = append(agents, e.ID)
			}
			if s.column == 0 {
				continue
			}
			users := 0
			for _, ed := range v.in[e.ID] {
				from, ok := v.byID[ed.From]
				if !ok || ed.Relation == contracts.RelConfigures || from.Kind == contracts.KindConfigSource || from.Kind == contracts.KindExecutable {
					continue
				}
				place(from, 0, "Other program")
				p.Links = append(p.Links, [2]string{from.ID, e.ID})
				users++
			}
			if users == 0 && e.Kind == contracts.KindCredentialRef && e.Attributes.CredentialSource == "env" {
				for _, a := range agents { // each program gets the variables of its terminal
					p.Links = append(p.Links, [2]string{a, e.ID})
				}
			}
		}
	}
}

// runs is where, but with the complete command of a server.
func (v *view) runs(e contracts.Entity) string {
	if e.Kind != contracts.KindMCPServer || e.Attributes.URL != "" || e.Attributes.Command == "" {
		return v.where(e)
	}
	s := oneLine(e.Attributes.Command+" "+strings.Join(e.Attributes.Args, " "), 400)
	if v.home != "" {
		s = strings.ReplaceAll(s, v.home+"/", "~/")
	}
	return s
}

func kindWord(k contracts.Kind) string {
	switch k {
	case contracts.KindMCPServer:
		return "connected server"
	case contracts.KindCredentialRef:
		return "key or login"
	case contracts.KindConfigSource:
		return "settings file"
	case contracts.KindExecutable, contracts.KindTool:
		return "program"
	}
	return string(k)
}

var edgeWords = strings.NewReplacer(" --uses--> ", " now uses ", " --launches--> ", " now starts ", " --exposes--> ", " now offers ", " --connects_to--> ", " now connects to ",
	" --configures--> ", " now sets up ", " (configured)", "", " (observed)", "", " (both)", "")

func changeOf(c contracts.ChangeEvent) pageChange {
	name := c.Name + " (" + kindWord(c.Kind) + ")"
	switch {
	case c.Field == "edge" && c.Type == contracts.ChangeRemoved:
		return pageChange{Mark: "gone", Text: strings.Replace(edgeWords.Replace(c.Before), " now ", " no longer ", 1)}
	case c.Field == "edge":
		return pageChange{Mark: "new", Text: edgeWords.Replace(c.After)}
	case c.Type == contracts.ChangeAdded:
		return pageChange{Mark: "new", Text: name + " was added"}
	case c.Type == contracts.ChangeRemoved:
		return pageChange{Mark: "gone", Text: name + " is gone"}
	case c.Field == "config":
		return pageChange{Mark: "changed", Text: name + " has other settings", Detail: configDelta(c.Before, c.After)}
	case c.Field == "unpinned":
		return pageChange{Mark: "changed", Text: name + " now downloads its newest version at every start", Detail: c.After}
	case c.Field == "sha256":
		return pageChange{Mark: "changed", Text: name + " was changed"}
	case c.Before == "":
		return pageChange{Mark: "changed", Text: name + ": the " + strings.ReplaceAll(c.Field, "_", " ") + " is now known", Detail: c.After}
	}
	return pageChange{Mark: "changed", Text: name + " has another " + strings.ReplaceAll(c.Field, "_", " "), Detail: c.Before + " → " + orDash(c.After)}
}

func (p *dashboard) blind(cov []contracts.CoverageEntry) {
	reg, _ := registry.Load()
	for _, c := range cov {
		if c.Status == contracts.CoverageUnavailable || c.Status == contracts.CoveragePartial {
			p.Blind = append(p.Blind, blindSpot{scopeLabel(c.Scope, reg), orDash(c.Reason), c.Status == contracts.CoveragePartial})
		} else {
			p.Complete++
		}
	}
	slices.SortStableFunc(p.Blind, func(x, y blindSpot) int { return cmp.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name)) })
}
