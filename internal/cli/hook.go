package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/redact"
	"github.com/alvinneal/Thrianta/internal/watch"
)

const (
	maxCall    = 32 << 20
	maxReasons = 3
	inbound    = "crossSessionInbound" // setting of Claude Code: messages from other sessions
)

// cmdHook is started by Claude Code before each use of a tool. It says nothing
// if the action looks harmless: then Claude Code decides as it always does. It
// never allows anything, and asks if it cannot tell.
func (a *App) cmdHook(args []string) error {
	fs := a.flags("hook")
	settings := fs.Bool("settings", false, "print the settings for Claude Code")
	fs.StringVar(&a.agent, "agent", agentClaude, "the agent that starts it: claude or copilot")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{"hook: no arguments expected"}
	}
	if a.agent != agentClaude && a.agent != agentCopilot {
		return usageError{"hook: the agent is claude or copilot"}
	}
	if *settings {
		return a.hookSettings()
	}
	in := a.In
	if in == nil {
		in = os.Stdin
	}
	event, why, reply, log := a.judge(in)
	log.Decision = contracts.DecisionNone
	if why != "" {
		decision := "ask"
		if event == "PreSkillShellCommand" { // nobody can be asked there
			decision = "deny"
		}
		log.Decision = contracts.Decision(decision)
		reply = map[string]any{"hookSpecificOutput": map[string]string{
			"hookEventName": "PreToolUse", "permissionDecision": decision, "permissionDecisionReason": why}}
	}
	if a.orders && event != "PreSkillShellCommand" {
		h, _ := reply["hookSpecificOutput"].(map[string]string)
		if h == nil {
			h = map[string]string{"hookEventName": event}
		}
		h["additionalContext"] = strings.TrimSpace(h["additionalContext"] + "\n" + noteMemory)
		if reply == nil {
			reply = map[string]any{}
		}
		reply["hookSpecificOutput"] = h
	}
	if note := strings.TrimSpace(a.news + "\n" + a.record(log)); note != "" {
		if reply == nil {
			reply = map[string]any{}
		}
		if old, ok := reply["systemMessage"]; ok {
			note = fmt.Sprint(old, "\n", note)
		}
		reply["systemMessage"] = note
	}
	if reply == nil {
		return nil
	}
	if a.agent == agentCopilot {
		answer, person := copilotReply(reply)
		if answer != nil {
			b, err := json.Marshal(answer)
			if err != nil {
				return err
			}
			fmt.Fprintln(a.Out, string(b))
		}
		if event == "PostToolUse" && person != "" {
			return copilotWarning(person)
		}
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
// after it. log is what the log says about it.
func (a *App) judge(in io.Reader) (event, why string, after map[string]any, log contracts.Event) {
	const unsure = "Thrianta could not check this action, so look at it yourself before you allow it."
	defer func() {
		if recover() != nil {
			why = unsure
		}
	}()
	log.Action = actionPlan
	b, err := io.ReadAll(io.LimitReader(in, maxCall+1))
	var c struct {
		watch.Call
		Event   string          `json:"hook_event_name"`
		Session string          `json:"session_id"`
		Parent  string          `json:"parent_agent_id"` // of Copilot
		ID      string          `json:"tool_use_id"`
		Result  json.RawMessage `json:"tool_response"`
		Output  json.RawMessage `json:"tool_result"` // the same, of Copilot
		Error   json.RawMessage `json:"error"`       // of a failed action
	}
	if err != nil || len(b) > maxCall || json.Unmarshal(b, &c) != nil || c.Tool == "" {
		return "", unsure, nil, log
	}
	event = c.Event
	var noName error
	if a.agent == agentCopilot {
		c.Tool, noName = a.copilotTool(c.Tool, c.Cwd)
		c.Session = a.rootSession(c.Session, c.Parent)
	}
	if c.ID == "" && event != "PreSkillShellCommand" { // older versions of Copilot give none
		c.ID = fmt.Sprintf("%016x", paceKey([]byte(c.Tool), c.Input))
	}
	describe(&log, a.agentName(), c.Call, c.Session, c.ID)
	s, noMemory := a.openSession(c.Session)
	var remembered *memoryStore
	if a.agent == agentClaude {
		var err error
		var changed []memoryLine
		if remembered, err = a.memoryStore(); err == nil {
			done := ""
			if strings.HasPrefix(event, "PostToolUse") {
				done = c.ID
			}
			changed, err = a.memoryChanged(remembered, c.Cwd, done)
		}
		a.news, a.orders = a.memoryNews(changed, err)
	}
	if event == "PostToolUse" || event == "PostToolUseFailure" { // it ran, so it was allowed
		if log.Action = actionRan; event == "PostToolUseFailure" {
			log.Action = actionFailed
		}
		s.wentOn(c.ID)
		a.serverRan(c.Tool, c.Session+" "+c.ID)
		p, ok := s.open[c.ID]
		if ok {
			s.add(sessionLine{ID: c.ID})
		}
		if p.Outside {
			after = a.checkRead(event, c.Tool, c.Result, c.Output, c.Error)
		}
		if after["hookSpecificOutput"] != nil {
			because(&log, "gives-orders", "a text from outside seems to give orders to the agent")
			s.add(sessionLine{c.ID, &watch.Memory{Warned: true}})
			s.add(sessionLine{ID: c.ID})
		} else if after != nil {
			because(&log, "not-checked", "a text from outside could not be checked completely")
		}
		return event, "", after, log
	}
	if c.Home = a.Env["HOME"]; c.Home == "" {
		c.Home, _ = os.UserHomeDir()
	}
	l, learned, err := watch.Ask(c.Call, s.memory)
	skill := event == "PreSkillShellCommand"
	l, excerpt, e := a.remembers(remembered, c.Call, c.ID, c.Session, s, l)
	if e != nil && noMemory == nil {
		noMemory = e
	}
	risky := len(l) > 0
	noServers := noName
	if w, e := a.newServer(c.Call, c.Session+" "+c.ID); e != nil {
		noServers = e
	} else if w != nil {
		l = append(l, *w)
	}
	// A skill cannot ask, and its commands are always the same: they only count.
	if w, e := s.tooMany(c.Call, c.ID, learned.Outside, !skill); w != nil {
		l = append(l, *w)
	} else if e != nil && noMemory == nil {
		noMemory = e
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
	if !learned.Empty() && !(skill && risky) { // a risky command of a skill does not run
		if e := s.add(sessionLine{c.ID, &learned}); e != nil {
			noMemory = e
		} else if skill || c.ID == "" { // nothing will say that it ran
			s.add(sessionLine{ID: c.ID})
		}
	}
	if noServers != nil {
		because(&log, "no-servers", "the connected server could not be checked")
	}
	if len(l) == 0 {
		if noServers != nil {
			return event, "Thrianta could not check whether you know this connected server (" + strconv.Quote(noServers.Error()) + ").", nil, log
		}
		if err != nil {
			because(&log, "unclear", "the action could not be understood")
			return event, unsure, nil, log
		}
		if noMemory != nil {
			because(&log, "no-memory", "the memory of the session could not be used")
			return event, "Thrianta could not read or write what it remembers about this session (" + strconv.Quote(noMemory.Error()) + "), so it may miss a danger that comes from an earlier step.", nil, log
		}
		return event, "", nil, log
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
	if l[0].Preview != "" {
		text.WriteString("\n" + l[0].Preview)
	}
	if excerpt != "" {
		text.WriteString("\nIt would remember " + excerpt)
	}
	if err != nil || noServers != nil {
		if err != nil {
			because(&log, "unclear", "the action could not be understood")
		}
		text.WriteString("\n- could not be checked completely")
	}
	text.WriteString("\nAllow it only if you expected this.")
	return event, text.String(), nil, log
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
	if a.agent == agentCopilot {
		return e.Encode(copilotSettings(exe))
	}
	// Without this, any program of the user can write to a running session.
	return e.Encode(object{inbound: "refuse", "hooks": object{
		"PreToolUse":           hook(tools, 10),
		"PostToolUse":          hook(tools, 30), // remembers that it ran, and checks what it returned
		"PostToolUseFailure":   hook(tools, 30),
		"PreSkillShellCommand": hook("Bash", 10),
	}})
}
