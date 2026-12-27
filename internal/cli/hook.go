package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/alvinneal/Thrianta/internal/watch"
)

const (
	maxCall    = 32 << 20
	maxReasons = 3
)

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
	event, why, reply := a.judge(in)
	if why != "" {
		decision := "ask"
		if event == "PreSkillShellCommand" { // nobody can be asked there
			decision = "deny"
		}
		reply = map[string]any{"hookSpecificOutput": map[string]string{
			"hookEventName": "PreToolUse", "permissionDecision": decision, "permissionDecisionReason": why}}
	}
	if reply == nil {
		return nil
	}
	b, err := json.Marshal(reply)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.Out, string(b))
	return nil
}

// judge returns why a person should be asked before an action, or what to say
// after it.
func (a *App) judge(in io.Reader) (event, why string, after any) {
	const unsure = "Thrianta could not check this action, so look at it yourself before you allow it."
	defer func() {
		if recover() != nil {
			why = unsure
		}
	}()
	b, err := io.ReadAll(io.LimitReader(in, maxCall+1))
	var c struct {
		watch.Call
		Event   string          `json:"hook_event_name"`
		Session string          `json:"session_id"`
		ID      string          `json:"tool_use_id"`
		Result  json.RawMessage `json:"tool_response"`
		Error   json.RawMessage `json:"error"` // of a failed action
	}
	if err != nil || len(b) > maxCall || json.Unmarshal(b, &c) != nil || c.Tool == "" {
		return "", unsure, nil
	}
	event = c.Event
	s, noMemory := a.openSession(c.Session)
	if event == "PostToolUse" || event == "PostToolUseFailure" { // it ran, so it was allowed
		p, ok := s.open[c.ID]
		if ok {
			s.add(sessionLine{ID: c.ID})
		}
		if p.Outside {
			after = a.checkRead(event, c.Tool, c.Result, c.Error)
		}
		return event, "", after
	}
	if c.Home = a.Env["HOME"]; c.Home == "" {
		c.Home, _ = os.UserHomeDir()
	}
	l, learned, err := watch.Ask(c.Call, s.memory)
	skill := event == "PreSkillShellCommand"
	if !learned.Empty() && !(skill && len(l) > 0) { // a risky command of a skill does not run
		if e := s.add(sessionLine{c.ID, &learned}); e != nil {
			noMemory = e
		} else if skill || c.ID == "" { // nothing will say that it ran
			s.add(sessionLine{ID: c.ID})
		}
	}
	if len(l) == 0 {
		if err != nil {
			return event, unsure, nil
		}
		if noMemory != nil {
			return event, "Thrianta could not read or write what it remembers about this session (" + strconv.Quote(noMemory.Error()) + "), so it may miss a danger that comes from an earlier step.", nil
		}
		return event, "", nil
	}
	var text strings.Builder
	text.WriteString("Thrianta paused this action, because it")
	for i, w := range l {
		if i == maxReasons {
			fmt.Fprintf(&text, "\n- and %d more", len(l)-i)
			break
		}
		text.WriteString("\n- " + w.Before())
	}
	text.WriteString("\nAllow it only if you expected this.")
	return event, text.String(), nil
}

func (a *App) hookSettings() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	type object = map[string]any
	hook := func(matcher string, seconds int) []object {
		return []object{{"matcher": matcher, "hooks": []object{{"type": "command", "command": exe, "args": []string{"hook"}, "timeout": seconds, "onFailure": "block"}}}}
	}
	const tools = "Bash|Monitor|Read|Grep|Write|Edit|NotebookEdit|WebFetch|WebSearch|mcp__.*"
	if _, err := textCheckProgram(); err != nil {
		fmt.Fprintln(a.Err, "Note: thrianta-textcheck is not beside this program, so what the agent reads is not checked. See docs/TEXTCHECK.md.")
	}
	e := json.NewEncoder(a.Out)
	e.SetIndent("", "  ")
	e.SetEscapeHTML(false)
	return e.Encode(object{"hooks": object{
		"PreToolUse":           hook(tools, 10),
		"PostToolUse":          hook(tools, 30), // remembers that it ran, and checks what it returned
		"PostToolUseFailure":   hook(tools, 30),
		"PreSkillShellCommand": hook("Bash", 10),
	}})
}
