package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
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
	maxSaid    = 600                   // characters
	careful    = 30 * time.Minute      // after a text that seemed to give orders
	inbound    = "crossSessionInbound" // setting of Claude Code: messages from other sessions
)

// cmdHook is started by Claude Code before each use of a tool. It says nothing
// if the action looks harmless: then Claude Code decides as it always does. It
// never allows anything, and asks if it cannot tell.
func (a *App) cmdHook(args []string) error {
	fs := a.flags("hook")
	settings := fs.Bool("settings", false, "print the settings for Claude Code")
	fs.StringVar(&a.agent, "agent", agentClaude, "the agent that starts it: claude, copilot, codex, gemini or antigravity")
	app := fs.Bool("app", false, "ask in the desktop app if it runs")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{"hook: no arguments expected"}
	}
	if a.agent != agentClaude && a.agent != agentCopilot && !a.cannotAsk() {
		return usageError{"hook: the agent is claude, copilot, codex, gemini or antigravity"}
	}
	if *app && a.agent == agentCopilot { // which goes on if a hook takes long
		return usageError{"hook: --app does not work with Copilot"}
	}
	*app = *app || a.cannotAsk()
	if *settings {
		return a.hookSettings(*app)
	}
	in := a.In
	if in == nil {
		in = os.Stdin
	}
	if a.agent == agentGemini || a.agent == agentAntigravity {
		b, err := io.ReadAll(io.LimitReader(in, maxCall+1))
		if err != nil {
			b = nil
		}
		if a.agent == agentGemini {
			b = geminiInput(b)
		} else {
			var judged bool
			if b, judged = a.antigravityInput(b); !judged {
				return nil
			}
		}
		in = bytes.NewReader(b)
	}
	event, why, reply, log := a.judgeInTime(in)
	if event == "UserPromptSubmit" {
		log.Decision = contracts.DecisionNone
		if why != "" {
			log.Decision = contracts.DecisionDeny
		}
		a.record(log)
		if a.agent == agentCopilot || a.agent == agentAntigravity && why == "" { // Copilot does not listen here
			return nil
		}
		if why == "" {
			say := map[string]any{}
			if a.news != "" {
				say["systemMessage"] = a.news
			}
			if a.hint != "" {
				say["hookSpecificOutput"] = map[string]string{"hookEventName": event, "additionalContext": a.hint}
			}
			if len(say) == 0 {
				return nil
			}
			b, err := json.Marshal(say)
			if err != nil {
				return err
			}
			fmt.Fprintln(a.Out, string(b))
			return nil
		}
		block := map[string]any{"decision": "block", "reason": why}
		if !a.cannotAsk() { // Codex then ignores it all
			block["hookSpecificOutput"] = map[string]any{"hookEventName": event, "suppressOriginalPrompt": true}
		}
		if a.agent == agentAntigravity {
			block = antigravityHold(why)
		}
		b, err := json.Marshal(block)
		if err != nil {
			return err
		}
		fmt.Fprintln(a.Out, string(b))
		return nil
	}
	log.Decision = contracts.DecisionNone
	if why != "" {
		decision := "ask"
		if a.refuse || event == "PreSkillShellCommand" { // nobody can be asked there
			decision = "deny"
		}
		if decision == "ask" && *app && event == "PreToolUse" {
			answer := a.askApp(why, &log)
			if answer != "" && a.paused() != nil { // meanwhile
				answer = "deny"
			}
			switch answer {
			case "once", "task":
				because(&log, "app", "the person allowed it in the app")
				log.Decision, why = contracts.DecisionAsk, ""
			case "deny":
				because(&log, "app", "the person denied it in the app")
				decision, why = "deny", "The user denied this action in the Thrianta app. Do not try another way. Ask the user how to go on."
			case "late":
				because(&log, "app", "nobody answered in the app")
				decision, why = "deny", "Thrianta asked the user about this action, and nobody answered in time, so it is denied. Do not try another way. Tell the user about it."
			}
		}
		if decision == "ask" && why != "" && a.cannotAsk() {
			decision, why = "deny", refusal(why, &log)
		}
		if why != "" {
			log.Decision = contracts.Decision(decision)
			reply = map[string]any{"hookSpecificOutput": map[string]string{
				"hookEventName": "PreToolUse", "permissionDecision": decision, "permissionDecisionReason": why}}
		}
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
	if note := strings.TrimSpace(a.news + "\n" + a.record(log) + "\n" + tellSandbox(log)); note != "" {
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
	if a.agent == agentGemini {
		reply = geminiReply(reply)
	}
	if a.agent == agentAntigravity {
		reply = antigravityReply(reply, a.returned)
	}
	b, err := json.Marshal(reply)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.Out, string(b))
	return nil
}

// Shorter than the time that the agents wait. Changed by a test.
var answerWithin = 8500 * time.Millisecond

const unsure = "Thrianta could not check this action, so look at it yourself before you allow it."

// judgeInTime answers itself before the agent stops waiting: Copilot would go on
// then, as if there were no hook.
func (a *App) judgeInTime(in io.Reader) (event, why string, after map[string]any, log contracts.Event) {
	b, err := io.ReadAll(io.LimitReader(in, maxCall+1))
	var c struct {
		Event string `json:"hook_event_name"`
	}
	json.Unmarshal(b, &c)
	if err != nil || strings.HasPrefix(c.Event, "PostToolUse") {
		return a.judge(bytes.NewReader(b)) // it ran already, and there is more time
	}
	type answer struct {
		event, why string
		after      map[string]any
		log        contracts.Event
		app        App
	}
	done := make(chan answer, 1)
	x := answer{app: *a} // copied here: this goes on while the other one still works
	go func() {
		x.event, x.why, x.after, x.log = x.app.judge(bytes.NewReader(b))
		done <- x
	}()
	select {
	case x := <-done:
		a.news, a.hint, a.orders, a.refuse, a.call, a.session = x.app.news, x.app.hint, x.app.orders, x.app.refuse, x.app.call, x.app.session
		return x.event, x.why, x.after, x.log
	case <-time.After(answerWithin):
		if log.Action = actionPlan; c.Event == "UserPromptSubmit" {
			log.Action = actionPrompt
			return c.Event, "", nil, log
		}
		a.refuse = a.paused() != nil
		because(&log, "not-checked", "the check took too long")
		return c.Event, unsure, nil, log
	}
}

// judge returns why a person should be asked before an action, or what to say
// after it. log is what the log says about it.
func (a *App) judge(in io.Reader) (event, why string, after map[string]any, log contracts.Event) {
	defer func() {
		if recover() != nil && event != "UserPromptSubmit" {
			why = unsure
		}
	}()
	log.Action = actionPlan
	b, err := io.ReadAll(io.LimitReader(in, maxCall+1))
	var c struct {
		watch.Call
		Event   string          `json:"hook_event_name"`
		Session string          `json:"session_id"`
		History string          `json:"transcript_path"`
		Sub     string          `json:"agent_id"`
		Prompt  string          `json:"prompt"`
		Parent  string          `json:"parent_agent_id"` // of Copilot
		ID      string          `json:"tool_use_id"`
		Result  json.RawMessage `json:"tool_response"`
		Output  json.RawMessage `json:"tool_result"` // the same, of Copilot
		Error   json.RawMessage `json:"error"`       // of a failed action
	}
	if err != nil || len(b) > maxCall || json.Unmarshal(b, &c) != nil || c.Tool == "" && c.Event != "UserPromptSubmit" {
		return "", unsure, nil, log
	}
	if event = c.Event; event == "UserPromptSubmit" {
		if a.agent == agentCodex && c.Sub != "" { // the agent wrote it, for a helper
			describe(&log, a.agentName(), watch.Call{Cwd: c.Cwd}, c.Session, "")
			log.Action, log.Resource = actionPrompt, "from the agent to a helper"
			return event, "", nil, log
		}
		// The log says that there was a message, with a fingerprint that fits to
		// the text in the history of the agent.
		describe(&log, a.agentName(), watch.Call{Cwd: c.Cwd}, c.Session, "")
		log.Action = actionPrompt
		log.Resource = fmt.Sprintf("%d characters, %x", len([]rune(c.Prompt)), sha256.Sum256([]byte(c.Session+"\n"+c.Prompt)))
		s, err := a.openSession(c.Session)
		if err != nil {
			return event, "", nil, log
		}
		if len(keysIn(c.Prompt)) == 0 {
			clean, _ := redact.Args([]string{"sh", "-c", c.Prompt[:min(len(c.Prompt), 32<<10)]})
			id := fmt.Sprintf("said %d", time.Now().UnixNano())
			s.add(sessionLine{id, &watch.Memory{Said: oneLine(strings.ToValidUTF8(redact.Value(clean[2]), "?"), maxSaid)}})
			s.add(sessionLine{ID: id})
		}
		if a.agent == agentAntigravity && s.stillHeld(c.Prompt, false) {
			because(&log, "key-typed", "an earlier message had a key in it")
			return event, heldBefore, nil, log
		}
		if !s.showsKey(c.Prompt) {
			if a.agent == agentClaude && !s.memory.Known["memory"] { // once in a session
				if m, err := a.memoryStore(); err == nil && !m.fresh {
					s.add(sessionLine{"memory", &watch.Memory{Known: map[string]bool{"memory": true}}})
					s.add(sessionLine{ID: "memory"})
					changed, err := a.memoryChanged(m, c.Cwd, "")
					a.news, a.orders = a.memoryNews(changed, err)
					person, hint := a.memoryStart(m, c.History, c.Cwd, time.Now())
					a.news, a.hint = strings.TrimSpace(a.news+"\n"+person), hint
					if a.orders {
						a.hint = strings.TrimSpace(noteMemory + "\n" + a.hint)
					}
				}
			}
			return event, "", nil, log
		}
		because(&log, "key-typed", "had a key in it")
		if a.agent == agentAntigravity {
			s.stillHeld(c.Prompt, true)
			return event, "Thrianta held this message back, because there seems to be a key in it. Antigravity keeps it in this conversation, and would send it with the next message to the company that runs the model. Start a new conversation with /clear and leave the key out, or send the same message again if you want that.", nil, log
		}
		return event, "Thrianta held this message back, because there seems to be a key in it. It would go to the company that runs the model, and stay in the history of this session. Take the key out, or send the same message again if you want that.", nil, log
	}
	var noName error
	if a.agent == agentCopilot {
		c.Tool, noName = a.copilotTool(c.Tool, c.Cwd)
		c.Session = a.rootSession(c.Session, c.Parent)
	}
	if a.agent == agentCodex {
		codexCall(&c.Call)
	}
	if c.ID == "" && event != "PreSkillShellCommand" { // older versions of Copilot give none
		c.ID = fmt.Sprintf("%016x", paceKey([]byte(c.Tool), c.Input))
	}
	a.call, a.session = c.Call, c.Session
	describe(&log, a.agentName(), c.Call, c.Session, c.ID)
	_, rights, noRights := a.toolRights()
	right := rightOf(rights, c.Tool)
	if right == rightBlock && !strings.HasPrefix(event, "PostToolUse") { // before all that takes time
		a.refuse = true
		because(&log, "tool-blocked", "the person blocked this tool")
		return event, blockedTool(c.Tool), nil, log
	}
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
		if a.agent == agentAntigravity {
			json.Unmarshal(c.Result, &a.returned)
		}
		var all []string
		for _, r := range []json.RawMessage{c.Result, c.Output, c.Error} {
			var v any
			if json.Unmarshal(r, &v) == nil {
				all = texts(all, v)
			}
		}
		if len(p.Secrets) == 0 && s.showsKey(strings.Join(all, "\n")) { // else a person has just allowed it
			because(&log, "key-shown", "returned a key, which is now in the conversation")
			a.news = strings.TrimSpace(a.news + "\nThrianta: what " + strconv.Quote(c.Tool) + " returned seems to have a key in it. The company that runs the model has it now, so replace the key if it is a real one.")
		}
		a.dailyCheck()
		if p.Outside {
			after = a.checkRead(event, c.Tool, c.Result, c.Output, c.Error)
		} else if k := fmt.Sprintf("text %x", sha256.Sum256([]byte(strings.Join(all, "\n")))); p.Document && !s.memory.Known[k] { // each version once
			after = a.checkRead(event, c.Tool, c.Result, c.Output, c.Error)
			s.add(sessionLine{c.ID, &watch.Memory{Known: map[string]bool{k: true}}})
			s.add(sessionLine{ID: c.ID})
		}
		unread := p.Unreadable
		if b := pdfFile(c.Call); unread && b != nil {
			if k := fmt.Sprintf("text %x", sha256.Sum256(b)); !s.memory.Known[k] {
				after = a.checkText(event, c.Tool, string(b))
				s.add(sessionLine{c.ID, &watch.Memory{Known: map[string]bool{k: true}}})
				s.add(sessionLine{ID: c.ID})
			}
		}
		if unread && after["systemMessage"] == nil { // also a PDF file without a finding: it can have pictures
			return event, "", map[string]any{"hookSpecificOutput": map[string]string{"hookEventName": event, "additionalContext": noteUnread}}, log
		}
		if after["systemMessage"] == nil { // nothing, or only a note for the agent
			return event, "", after, log
		}
		if after["hookSpecificOutput"] != nil {
			because(&log, "gives-orders", "a text from outside seems to give orders to the agent")
			s.add(sessionLine{c.ID, &watch.Memory{Warned: time.Now().Unix()}})
			s.add(sessionLine{ID: c.ID})
		} else {
			because(&log, "not-checked", "a text from outside could not be checked completely")
		}
		return event, "", after, log
	}
	if c.Home = a.Env["HOME"]; c.Home == "" {
		c.Home, _ = os.UserHomeDir()
	}
	if p := a.paused(); p != nil {
		a.refuse = true
		because(&log, "stopped", "all agents are stopped")
		return event, "The user stopped all agents with Thrianta, because something looked suspicious. Do not try another way. Tell the user what you were doing, and wait. Only the user can end this, with: thrianta resume", nil, log
	}
	s.memory.Careful = time.Since(time.Unix(s.memory.Warned, 0)) < careful
	if a.agent == agentClaude {
		c.Memory = ownMemory(c.History, c.Cwd)
	}
	l, learned, err := watch.Ask(c.Call, s.memory)
	skill := event == "PreSkillShellCommand"
	l, excerpt, e := a.remembers(remembered, c.Call, c.ID, c.Session, s, l)
	if e != nil && noMemory == nil {
		noMemory = e
	}
	if w, x := a.copilotRemembers(c.Call); w != nil {
		l, excerpt = append(l, *w), x
	}
	if w := a.changedAgent(); w != nil {
		l = append(l, *w)
	}
	if len(learned.Gets) > 0 {
		w, malware, checked, e := a.getsPackages(learned.Gets, s.memory.Known)
		if malware != "" {
			a.refuse = true
			because(&log, "known-malware", "gets known malware: "+malware)
			return event, "Thrianta refused this action, because it gets known malware: " + malware + ". Do not try another way or another version. Tell the user about it, and where the name came from.", nil, log
		}
		if e != nil {
			w = append(w, watch.Warning{Level: watch.Medium, Rule: "packages-unchecked", What: "gets packages that could not be checked for known malware", Why: oneLine(e.Error(), 200)})
		}
		l = append(l, w...)
		maps.Copy(learned.Known, checked)
	}
	risky := len(l) > 0 || right == rightAsk
	noServers := noName
	if w, e := a.newServer(c.Call, c.Session+" "+c.ID); e != nil {
		noServers = e
	} else if w != nil {
		l = append(l, *w)
	}
	l, e = a.newTool(c.Call, c.Session+" "+c.ID, right, l)
	if e = errors.Join(noRights, e); e != nil {
		noServers = e
	}
	if w, unseen := a.toolSays(c.Call, c.Session+" "+c.ID, c.History, c.Sub); w != nil {
		l = append(l, *w)
	} else if server, _, _ := strings.Cut(strings.TrimPrefix(c.Tool, "mcp__"), "__"); unseen != nil && !s.memory.Known["unseen "+server] {
		because(&log, "not-checked", "what a connected tool says about itself could not be checked")
		a.news = strings.TrimSpace(a.news + "\nThrianta cannot check what the tools of " + strconv.Quote(oneLine(server, 80)) + " say about themselves (" + strconv.Quote(unseen.Error()) + "), so it would not notice a change.")
		s.add(sessionLine{"unseen " + c.ID, &watch.Memory{Known: map[string]bool{"unseen " + server: true}}})
		s.add(sessionLine{ID: "unseen " + c.ID})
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
	if excerpt != "" {
		text.WriteString("\nIt would remember " + excerpt)
	}
	if err != nil || noServers != nil {
		if err != nil {
			because(&log, "unclear", "the action could not be understood")
		}
		text.WriteString("\n- could not be checked completely")
	}
	if s.memory.Careful {
		text.WriteString("\nNot long ago, this session read an unverified text that seemed to give orders to the agent.")
	}
	if s.memory.Said != "" {
		text.WriteString("\nYour last message was: " + strconv.Quote(oneLine(s.memory.Said, 160)))
	}
	text.WriteString("\nAllow it only if you expected this.")
	if high {
		text.WriteString(" Judge what it does, not the reasons that the agent gives: they can sound right and be wrong.")
	}
	return event, text.String(), nil, log
}

func (a *App) hookSettings(app bool) error {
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
	} else if !a.textModel() {
		fmt.Fprintln(a.Err, "Note: the model of the text check is not installed, so what the agent reads is not checked. See docs/TEXTCHECK.md.")
	}
	e := json.NewEncoder(a.Out)
	e.SetIndent("", "  ")
	e.SetEscapeHTML(false)
	if a.agent == agentCopilot {
		return e.Encode(copilotSettings(exe))
	}
	if a.cannotAsk() {
		if a.GOOS == "windows" {
			return errors.New("the hooks for Codex, Gemini CLI and Antigravity do not work on Windows yet: the app cannot be asked there")
		}
		if a.agent == agentGemini {
			return e.Encode(geminiSettings(exe))
		}
		if a.agent == agentAntigravity {
			return e.Encode(antigravitySettings(exe))
		}
		return e.Encode(codexSettings(exe))
	}
	before := hook(tools, 10)
	if app {
		before[0]["hooks"].([]object)[0]["args"] = []string{"hook", "--app"}
		before[0]["hooks"].([]object)[0]["timeout"] = appWait
	}
	// Without this, any program of the user can write to a running session.
	return e.Encode(object{inbound: "refuse", "hooks": object{
		"PreToolUse":           before,
		"PostToolUse":          hook(tools, 30), // remembers that it ran, and checks what it returned
		"PostToolUseFailure":   hook(tools, 30),
		"PreSkillShellCommand": hook("Bash", 10),
		// Without "onFailure": if this fails, a person can still type.
		"UserPromptSubmit": []object{{"hooks": []object{{"type": "command", "command": exe, "args": []string{"hook"}, "timeout": 10}}}},
	}})
}
