package cli

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/alvinneal/Thrianta/internal/watch"
)

// Antigravity CLI came after Gemini CLI, and has other hooks again. What differs
// is here. Tried with 1.6.7, which goes on with the action if a hook
//   - ends with any error, also with status 2 and a text,
//   - does not answer in its own form, or takes longer than its time limit,
//   - answers "ask" or "force_ask", and the person started it with
//     --dangerously-skip-permissions.
//
// So a question is for the app, and without the app it is a refusal.
//
// The hooks of a project can switch off one of the user that they know the name of.
// They can also change a command after this hook saw it. But they are commands
// themselves, and run without a question, so that gives a project nothing new.
// https://antigravity.google/docs/hooks

const agentAntigravity = "antigravity"

func (a *App) antigravityHome() string { return filepath.Join(a.home(), ".gemini", "config") }

// Tools of Antigravity itself that do nothing outside of the session. What helpers
// do comes to the hook like all else. Others that are not known count as connected.
var antigravityOwn = []string{"ask_question", "define_subagent", "finish", "generate_image", "invoke_subagent", "list_resources", "manage_subagents",
	"manage_task", "schedule", "send_message", "swarm", "update_steps"}

// antigravityInput writes what Antigravity sends as Claude Code would. What it
// cannot read stays as it is, which gives a refusal. It reports false if there is
// nothing to judge.
func (a *App) antigravityInput(b []byte) ([]byte, bool) {
	var c struct {
		Event  string `json:"hookEventName"`
		Talk   string `json:"conversationId"`
		Root   string `json:"rootConversationId"`
		Cwd    string `json:"cwd"`
		Said   string `json:"lastUserInput"`
		Number int    `json:"invocationNum"`
		Result string `json:"result"`
		Error  string `json:"error"`
		Call   struct {
			ID   string         `json:"id"`
			Name string         `json:"name"`
			Args map[string]any `json:"args"`
		} `json:"toolCall"`
	}
	if len(b) > maxCall || json.Unmarshal(b, &c) != nil {
		return nil, true
	}
	if c.Root == "" {
		c.Root = c.Talk
	}
	m := map[string]any{"hook_event_name": c.Event, "session_id": c.Root, "cwd": c.Cwd}
	switch c.Event {
	case "PreInvocation":
		// Before each request to the model. Only the first one brings a message, and
		// what a helper gets is from the agent.
		if c.Number != 0 || c.Said == "" || c.Talk != c.Root {
			return nil, false
		}
		m["hook_event_name"], m["prompt"] = "UserPromptSubmit", c.Said
	case "PreToolUse", "PostToolUse":
		m["tool_name"], m["tool_input"] = antigravityTool(c.Call.Name, c.Call.Args)
		if s, ok := strings.CutPrefix(c.Call.Name, "mcp_"); ok {
			m["tool_name"] = a.eagerTool(s, c.Cwd)
		}
		m["tool_use_id"] = c.Call.ID
		if c.Event == "PostToolUse" {
			m["tool_response"] = c.Result
			if c.Error != "" {
				m["hook_event_name"], m["error"] = "PostToolUseFailure", c.Error
			}
		}
	case "SessionStart", "PostInvocation", "Stop":
		return nil, false
	}
	out, err := json.Marshal(m)
	if err != nil {
		return nil, true
	}
	return out, true
}

// eagerTool is for a connected tool that the settings offer to the model directly.
// Its name is that of the server and that of the tool, with "_" between them. If
// more than one server fits, it counts as unknown.
func (a *App) eagerTool(name, cwd string) string {
	found := map[string]bool{}
	all, _ := a.serverSettings(cwd)
	for _, s := range all {
		if tool, ok := strings.CutPrefix(name, s.name+"_"); ok {
			found["mcp__"+s.name+"__"+tool] = true
		}
	}
	if len(found) == 1 {
		for tool := range found {
			return tool
		}
	}
	return "mcp__" + notInName.ReplaceAllString("mcp_"+name, "_")
}

func antigravityTool(name string, in map[string]any) (string, map[string]any) {
	text := func(k string) string { s, _ := in[k].(string); return s }
	command := func(before, k string) (string, map[string]any) {
		s, ok := in[k].(string)
		if !ok { // without a command it is a refusal
			return "Bash", map[string]any{}
		}
		if before != "" {
			s = before + shellQuote(s)
		}
		return "Bash", map[string]any{"command": s}
	}
	file := text("Path")
	if u, err := url.Parse(file); err == nil && u.Scheme == "file" { // read_file takes that too
		file = u.Path
	}
	switch name {
	case "run_command":
		return command("", "CommandLine")
	case "manage_task":
		if text("Action") == "send_input" { // to a program that runs already, mostly a shell
			return command("", "Input")
		}
	case "run_workflow": // a script in Python, with all rights of the person
		if text("ScriptPath") != "" {
			return command("python3 ", "ScriptPath")
		}
		return command("python3 -c ", "Script")
	case "read_file":
		return "Read", map[string]any{"file_path": file}
	case "write_file":
		return "Write", map[string]any{"file_path": file, "content": in["Content"]}
	case "edit_file":
		now := []string{}
		if s := text("Replacement"); s != "" {
			now = append(now, s)
		}
		l, _ := in["Edits"].([]any)
		for _, x := range l {
			e, _ := x.(map[string]any)
			s, _ := e["Replacement"].(string)
			now = append(now, s)
		}
		return "Edit", map[string]any{"file_path": file, "new_string": strings.Join(now, "\n")}
	case "search_web":
		return "WebSearch", in
	case "call_mcp_tool":
		args, _ := in["Arguments"].(map[string]any)
		return "mcp__" + notInName.ReplaceAllString(text("ServerName"), "_") + "__" + text("ToolName"), args
	case "read_resource":
		return "mcp__" + notInName.ReplaceAllString(text("ServerName"), "_") + "__read_mcp_resource", in
	}
	if name == "" || slices.Contains(antigravityOwn, name) {
		return name, in
	}
	return "mcp__" + notInName.ReplaceAllString(name, "_"), in
}

// antigravityReply gives an answer the form that Antigravity wants. It shows the
// person nothing of a hook, so what is for them goes to the agent too. The result
// is what the action returned: a note can only be put before it.
func antigravityReply(reply map[string]any, result string) map[string]any {
	h, _ := reply["hookSpecificOutput"].(map[string]string)
	person, _ := reply["systemMessage"].(string)
	if h["permissionDecision"] != "" {
		return map[string]any{"decision": "deny", "reason": strings.TrimSpace(h["permissionDecisionReason"] + "\n" + person)}
	}
	note := h["additionalContext"]
	if person != "" {
		note = strings.TrimSpace(note + "\nTell the user: " + person)
	}
	if note == "" || result == "" {
		return map[string]any{}
	}
	return map[string]any{"overwriteResult": note + "\n\n" + result}
}

// antigravityHold stops a message before it goes to the model.
func antigravityHold(why string) map[string]any {
	return map[string]any{"injectSteps": []any{map[string]any{"errorMessage": map[string]string{"userMessage": why}}}, "terminationBehavior": "terminate"}
}

// Antigravity keeps a message that was held back in the conversation, and would
// send it with the next one.
const heldBefore = "Thrianta held this message back, because an earlier one in this conversation seems to have a key in it. Antigravity would now send both to the company that runs the model. Start a new conversation with /clear, or send the earlier message again if you want that."

// stillHeld reports whether a message that was held back is still in the
// conversation. Sending it again is a yes to it.
//
// ponytail: a turn that starts by itself, after a background task, looks like the
// last message sent again. It needs the transcript to tell them apart.
func (s *session) stillHeld(text string, now bool) bool {
	known, held := map[string]bool{}, false
	for _, k := range keysIn(text) {
		k = fmt.Sprintf("%x", sha256.Sum256([]byte(k)))
		if now {
			known["held "+k] = true
		} else if s.memory.Known["held "+k] {
			known["sent "+k] = true
		}
	}
	for k := range s.memory.Known {
		if k, ok := strings.CutPrefix(k, "held "); ok && !known["sent "+k] && !s.memory.Known["sent "+k] {
			held = true
		}
	}
	if len(known) > 0 {
		id := fmt.Sprintf("held %d", time.Now().UnixNano())
		s.add(sessionLine{id, &watch.Memory{Known: known}})
		s.add(sessionLine{ID: id})
	}
	return held
}

func antigravitySettings(exe string) any {
	type object = map[string]any
	hook := func(seconds int, before, after string) []object {
		return []object{{"type": "command", "command": before + shellCommand(exe, agentAntigravity) + after, "timeout": seconds}}
	}
	// Only an answer with status 0 stops an action, also if Thrianta is gone or breaks.
	stop := `) && printf '%s\n' "$o" || echo '{"decision":"deny","reason":"Thrianta did not work, so this action is refused. Tell the user."}'`
	// A project can switch off a hook that it knows the name of.
	return object{"thrianta-" + rand.Text(): object{
		"PreToolUse":    []object{{"matcher": "*", "hooks": hook(appWait, "o=$(", stop)}},
		"PostToolUse":   []object{{"matcher": "*", "hooks": hook(30, "", "")}},
		"PreInvocation": hook(10, "", ""),
	}}
}

// antigravityOff finds the files that switch off our hook for Antigravity.
func (a *App) antigravityOff() (l []string) {
	type entry struct{ Enabled *bool }
	user := filepath.Join(a.antigravityHome(), "hooks.json")
	all, _ := readSettings(user)
	files := []string{user}
	for _, d := range a.projects() {
		files = append(files, filepath.Join(d, ".agents", "hooks.json"))
	}
	for name, raw := range all {
		if !strings.Contains(string(raw), "--agent "+agentAntigravity) {
			continue
		}
		for _, f := range files {
			m, _ := readSettings(f)
			var e entry
			if json.Unmarshal(m[name], &e) == nil && e.Enabled != nil && !*e.Enabled && !slices.Contains(l, f) {
				l = append(l, f)
			}
		}
	}
	return l
}
