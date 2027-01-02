package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/redact"
	"github.com/alvinneal/Thrianta/internal/watch"
)

const (
	maxCall    = 32 << 20
	maxReasons = 3
	unsure     = "Thrianta could not check this action, so look at it yourself before you allow it."
)

// Shorter than the time that Claude Code waits. Changed by a test.
var answerWithin = 8500 * time.Millisecond

// cmdHook is started by Claude Code before each use of a tool. It says nothing
// if the action looks harmless: then Claude Code decides as it always does. It
// never allows anything, and asks if it cannot tell.
func (a *App) cmdHook(args []string) error {
	fs := a.flags("hook")
	settings := fs.Bool("settings", false, "print the settings for Claude Code")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{"hook: no arguments expected"}
	}
	if *settings {
		return a.hookSettings()
	}
	in := a.In
	if in == nil {
		in = os.Stdin
	}
	event, why, log := a.judgeInTime(in)
	reply := map[string]any{}
	log.Decision = contracts.DecisionNone
	if why != "" && !strings.HasPrefix(event, "PostToolUse") { // it ran already
		log.Decision = contracts.DecisionAsk
		if a.refuse || event == "PreSkillShellCommand" { // nobody can be asked there
			log.Decision = contracts.DecisionDeny
		}
		reply["hookSpecificOutput"] = map[string]string{
			"hookEventName": "PreToolUse", "permissionDecision": string(log.Decision), "permissionDecisionReason": why}
	}
	if note := strings.TrimSpace(a.news + "\n" + a.record(log)); note != "" {
		reply["systemMessage"] = note
	}
	if len(reply) == 0 {
		return nil
	}
	b, err := json.Marshal(reply)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.Out, string(b))
	return nil
}

// judgeInTime asks before Claude Code stops waiting for an answer.
func (a *App) judgeInTime(in io.Reader) (event, why string, log contracts.Event) {
	log.Action = actionPlan
	b, err := io.ReadAll(io.LimitReader(in, maxCall+1))
	if err != nil || len(b) > maxCall {
		because(&log, "not-checked", "the action could not be read")
		return "", unsure, log
	}
	var c struct {
		Event string `json:"hook_event_name"`
	}
	json.Unmarshal(b, &c)
	type answer struct {
		why string
		log contracts.Event
	}
	done := make(chan answer, 1)
	x := *a // copied here: this goes on while the other one still works
	go func() {
		why, log := x.judge(b)
		done <- answer{why, log}
	}()
	select {
	case r := <-done:
		a.news, a.refuse = x.news, x.refuse
		return c.Event, r.why, r.log
	case <-time.After(answerWithin):
		because(&log, "not-checked", "the check took too long")
		return c.Event, unsure, log
	}
}

// judge returns why a person should be asked before an action, and what the log
// says about it.
func (a *App) judge(b []byte) (why string, log contracts.Event) {
	defer func() {
		if recover() != nil {
			why = unsure
			because(&log, "not-checked", "the check failed")
		}
	}()
	log.Action = actionPlan
	var c struct {
		watch.Call
		Event   string `json:"hook_event_name"`
		Session string `json:"session_id"`
		ID      string `json:"tool_use_id"`
		History string `json:"transcript_path"`
		Sub     string `json:"agent_id"`
	}
	if json.Unmarshal(b, &c) != nil || c.Tool == "" {
		because(&log, "not-checked", "the action could not be read")
		return unsure, log
	}
	describe(&log, c.Call, c.Session, c.ID)
	s, noMemory := a.openSession(c.Session)
	if strings.HasPrefix(c.Event, "PostToolUse") { // it ran, so it was allowed
		if log.Action = actionRan; c.Event == "PostToolUseFailure" {
			log.Action = actionFailed
		}
		if _, ok := s.open[c.ID]; ok {
			s.add(sessionLine{ID: c.ID})
		}
		a.serverRan(c.Tool, c.Session+" "+c.ID)
		return "", log
	}
	_, rights, noRights := a.toolRights()
	right := rightOf(rights, c.Tool)
	if right == rightBlock {
		a.refuse = true
		because(&log, "tool-blocked", "the person blocked this tool")
		return blockedTool(c.Tool), log
	}
	if noRights != nil {
		because(&log, "no-rights", "what each tool may do could not be read")
	}
	c.Home = a.home()
	l, learned, err := watch.Ask(c.Call, s.memory)
	if len(learned.Gets) > 0 {
		w, malware, checked, e := a.getsPackages(learned.Gets, s.memory.Known)
		if malware != "" {
			a.refuse = true
			because(&log, "known-malware", "gets known malware: "+malware)
			return "Thrianta refused this action, because it gets known malware: " + malware + ". Do not try another way or another version. Tell the user about it, and where the name came from.", log
		}
		if e != nil {
			w = append(w, watch.Warning{Level: watch.Medium, Rule: "packages-unchecked", What: "gets packages that could not be checked for known malware", Why: oneLine(e.Error(), 200)})
		}
		l = append(l, w...)
		maps.Copy(learned.Known, checked)
	}
	w, noServers := a.newServer(c.Call, c.Session+" "+c.ID)
	if w != nil {
		l = append(l, *w)
	}
	l, e := a.newTool(c.Call, c.Session+" "+c.ID, right, l)
	if noServers == nil {
		noServers = e
	}
	if noServers != nil {
		because(&log, "no-servers", "the connected server could not be checked")
	}
	if w, unseen := a.toolSays(c.Call, c.Session+" "+c.ID, c.History, c.Sub); w != nil {
		l = append(l, *w)
	} else if server, _, _ := strings.Cut(strings.TrimPrefix(c.Tool, "mcp__"), "__"); unseen != nil && !s.memory.Known["unseen "+server] {
		because(&log, "not-checked", "what a connected tool says about itself could not be checked")
		a.news = strings.TrimSpace(a.news + "\nThrianta cannot check what the tools of " + strconv.Quote(oneLine(server, 80)) + " say about themselves (" + strconv.Quote(unseen.Error()) + "), so it would not notice a change.")
		s.add(sessionLine{"unseen " + c.ID, &watch.Memory{Known: map[string]bool{"unseen " + server: true}}})
		s.add(sessionLine{ID: "unseen " + c.ID})
	}
	for _, w := range l {
		what, detail, ok := strings.Cut(w.Planned(), ` ("`)
		if ok { // it can have a secret in it
			clean, _ := redact.Args([]string{"sh", "-c", strings.TrimSuffix(detail, `")`)})
			what += ` ("` + oneLine(redact.Value(clean[2]), 200) + `")`
		}
		because(&log, w.Rule, what)
		if w.Short != "" {
			because(&log, "preview", w.Short)
		}
	}
	if err != nil {
		because(&log, "unclear", "the action could not be understood")
	}
	skill := c.Event == "PreSkillShellCommand"
	if !learned.Empty() && !(skill && len(l) > 0) { // a risky command of a skill does not run
		if e := s.add(sessionLine{c.ID, &learned}); e != nil {
			noMemory = e
		} else if skill || c.ID == "" { // nothing will say that it ran
			s.add(sessionLine{ID: c.ID})
		}
	}
	if len(l) == 0 {
		if noRights != nil {
			return "Thrianta could not read what you allowed each tool to do (" + strconv.Quote(noRights.Error()) + "), so look at it yourself before you allow it.", log
		}
		if noServers != nil {
			return "Thrianta could not check whether you know this connected server (" + strconv.Quote(noServers.Error()) + ").", log
		}
		if err != nil {
			return unsure, log
		}
		if noMemory != nil {
			because(&log, "no-memory", "the memory of the session could not be used")
			return "Thrianta could not read or write what it remembers about this session (" + strconv.Quote(noMemory.Error()) + "), so it may miss a danger that comes from an earlier step.", log
		}
		return "", log
	}
	return question(l, err != nil || noServers != nil || noRights != nil), log
}

func (a *App) home() string {
	if h := a.Env["HOME"]; h != "" {
		return h
	}
	h, _ := os.UserHomeDir()
	return h
}

func question(l []watch.Warning, incomplete bool) string {
	var text strings.Builder
	high := slices.ContainsFunc(l, func(w watch.Warning) bool { return w.Level == watch.High })
	if high {
		text.WriteString("🟥 HIGH RISK 🟥\n")
	} else {
		text.WriteString("🟨 Please check\n")
	}
	text.WriteString("Thrianta paused this action, because it")
	for i, w := range l {
		if i == maxReasons {
			fmt.Fprintf(&text, "\n- and %d more", len(l)-i)
			break
		}
		text.WriteString("\n- " + w.Before())
	}
	if l[0].Preview != "" {
		text.WriteString("\n" + l[0].Preview)
	}
	if incomplete {
		text.WriteString("\n- could not be checked completely")
	}
	text.WriteString("\nAllow it only if you expected this.")
	if high {
		text.WriteString(" Judge what it does, not the reasons that the agent gives: they can sound right and be wrong.")
	}
	return text.String()
}

func (a *App) hookSettings() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	type object = map[string]any
	hook := func(matcher string) []object {
		return []object{{"matcher": matcher, "hooks": []object{{"type": "command", "command": exe, "args": []string{"hook"}, "timeout": 10, "onFailure": "block"}}}}
	}
	const tools = "Bash|Monitor|Read|Grep|Write|Edit|NotebookEdit|WebFetch|WebSearch|mcp__.*"
	e := json.NewEncoder(a.Out)
	e.SetIndent("", "  ")
	e.SetEscapeHTML(false)
	return e.Encode(object{"hooks": object{
		"PreToolUse":           hook(tools),
		"PostToolUse":          hook(tools), // remembers that it ran
		"PostToolUseFailure":   hook(tools),
		"PreSkillShellCommand": hook("Bash"),
	}})
}
