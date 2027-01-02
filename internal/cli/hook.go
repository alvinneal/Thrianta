package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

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
	event, why := a.judgeInTime(in)
	if why == "" || strings.HasPrefix(event, "PostToolUse") {
		return nil
	}
	decision := "ask"
	if event == "PreSkillShellCommand" { // nobody can be asked there
		decision = "deny"
	}
	b, err := json.Marshal(map[string]any{"hookSpecificOutput": map[string]string{
		"hookEventName": "PreToolUse", "permissionDecision": decision, "permissionDecisionReason": why}})
	if err != nil {
		return err
	}
	fmt.Fprintln(a.Out, string(b))
	return nil
}

// judgeInTime asks before Claude Code stops waiting for an answer.
func (a *App) judgeInTime(in io.Reader) (event, why string) {
	b, err := io.ReadAll(io.LimitReader(in, maxCall+1))
	if err != nil || len(b) > maxCall {
		return "", unsure
	}
	var c struct {
		Event string `json:"hook_event_name"`
	}
	json.Unmarshal(b, &c)
	done := make(chan string, 1)
	x := *a // copied here: this goes on while the other one still works
	go func() { done <- x.judge(b) }()
	select {
	case why = <-done:
		return c.Event, why
	case <-time.After(answerWithin):
		return c.Event, unsure
	}
}

// judge returns why a person should be asked before an action.
func (a *App) judge(b []byte) (why string) {
	defer func() {
		if recover() != nil {
			why = unsure
		}
	}()
	var c struct {
		watch.Call
		Event   string `json:"hook_event_name"`
		Session string `json:"session_id"`
		ID      string `json:"tool_use_id"`
	}
	if json.Unmarshal(b, &c) != nil || c.Tool == "" {
		return unsure
	}
	s, noMemory := a.openSession(c.Session)
	if strings.HasPrefix(c.Event, "PostToolUse") { // it ran, so it was allowed
		if _, ok := s.open[c.ID]; ok {
			s.add(sessionLine{ID: c.ID})
		}
		return ""
	}
	if c.Home = a.Env["HOME"]; c.Home == "" {
		c.Home, _ = os.UserHomeDir()
	}
	l, learned, err := watch.Ask(c.Call, s.memory)
	skill := c.Event == "PreSkillShellCommand"
	if !learned.Empty() && !(skill && len(l) > 0) { // a risky command of a skill does not run
		if e := s.add(sessionLine{c.ID, &learned}); e != nil {
			noMemory = e
		} else if skill || c.ID == "" { // nothing will say that it ran
			s.add(sessionLine{ID: c.ID})
		}
	}
	if len(l) == 0 {
		if err != nil {
			return unsure
		}
		if noMemory != nil {
			return "Thrianta could not read or write what it remembers about this session (" + strconv.Quote(noMemory.Error()) + "), so it may miss a danger that comes from an earlier step."
		}
		return ""
	}
	return question(l, err != nil)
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
