package cli

import (
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
)

// Gemini CLI has other names for events, tools and answers than Claude Code.
// What differs is here. Tried with 0.74.1, which goes on with the action if a hook
//   - answers in the form of Claude Code,
//   - ends with an error, also with status 2 if there is no error output,
//   - takes longer than its time limit.
//
// It knows the answer "ask", but that is not documented, and without a terminal it
// waits forever. So a question is for the app, and without the app it is a refusal.
//
// The settings of a project can switch off all hooks, or those with a given name.
// https://geminicli.com/docs/hooks/reference

const agentGemini = "gemini"

// cannotAsk is about agents that go on with the action if a hook wants to ask.
func (a *App) cannotAsk() bool {
	return a.agent == agentCodex || a.agent == agentGemini || a.agent == agentAntigravity
}

func (a *App) geminiHome() string {
	h := a.Env["GEMINI_CLI_HOME"]
	if h == "" {
		h = a.home()
	}
	return filepath.Join(h, ".gemini")
}

var geminiEvents = map[string]string{"BeforeTool": "PreToolUse", "AfterTool": "PostToolUse", "BeforeAgent": "UserPromptSubmit"}

// Tools of Gemini CLI itself that do nothing outside of the session, or only list
// the names of files. All others that are not known count as connected ones.
var geminiOwn = []string{"activate_skill", "ask_user", "complete_task", "enter_plan_mode", "exit_plan_mode", "get_internal_docs", "glob", "invoke_agent",
	"list_background_processes", "list_directory", "list_mcp_resources", "read_background_output", "update_topic", "write_todos",
	"tracker_add_dependency", "tracker_create_task", "tracker_get_task", "tracker_list_tasks", "tracker_update_task", "tracker_visualize"}

// geminiInput writes what Gemini CLI sends as Claude Code would. What it cannot
// read stays as it is, which gives a question.
func geminiInput(b []byte) []byte {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return b
	}
	event, _ := m["hook_event_name"].(string)
	m["hook_event_name"] = geminiEvents[event]
	if r, _ := m["tool_response"].(map[string]any); r["error"] != nil {
		m["hook_event_name"] = "PostToolUseFailure"
	}
	in, _ := m["tool_input"].(map[string]any)
	dir, _ := in["dir_path"].(string)
	tool, _ := m["tool_name"].(string)
	server, _ := m["mcp_context"].(map[string]any)
	switch name, _ := server["server_name"].(string); {
	case name != "":
		own, _ := server["tool_name"].(string)
		tool = "mcp__" + notInName.ReplaceAllString(name, "_") + "__" + own
	case tool == "run_shell_command":
		tool = "Bash"
		if dir != "" {
			if cwd, _ := m["cwd"].(string); !filepath.IsAbs(dir) {
				dir = filepath.Join(cwd, dir)
			}
			m["cwd"] = dir
		}
	case tool == "read_file":
		tool = "Read"
	case tool == "read_many_files":
		tool = "Read"
		if l, _ := in["include"].([]any); len(l) > 0 {
			in["path"], in["paths"] = l[0], l
		}
	case tool == "grep_search" || tool == "search_file_content":
		tool = "Grep"
		if in["path"] == nil && dir != "" {
			in["path"] = dir
		}
	case tool == "write_file":
		tool = "Write"
	case tool == "replace":
		tool = "Edit"
	case tool == "google_web_search":
		tool = "WebSearch"
	case tool == "web_fetch":
		// The addresses are words in a text.
		text, _ := in["prompt"].(string)
		l := slices.DeleteFunc(strings.Fields(text), func(s string) bool { return !strings.Contains(s, "://") })
		if s, _ := in["url"].(string); s != "" {
			l = append(l, s)
		}
		if len(l) > 0 {
			tool, in["url"], in["urls"] = "WebFetch", l[0], l[1:]
		}
	case tool != "" && !slices.Contains(geminiOwn, tool):
		tool = "mcp__" + notInName.ReplaceAllString(tool, "_")
	}
	m["tool_name"] = tool
	if out, err := json.Marshal(m); err == nil {
		return out
	}
	return b
}

// geminiReply gives an answer the form that Gemini CLI wants.
func geminiReply(reply map[string]any) map[string]any {
	out := map[string]any{}
	if s := reply["systemMessage"]; s != nil {
		out["systemMessage"] = s
	}
	h, _ := reply["hookSpecificOutput"].(map[string]string)
	if h["permissionDecision"] != "" {
		out["decision"], out["reason"] = "deny", h["permissionDecisionReason"]
	}
	if s := h["additionalContext"]; s != "" {
		out["hookSpecificOutput"] = map[string]string{"hookEventName": "AfterTool", "additionalContext": s}
	}
	return out
}

func geminiSettings(exe string) any {
	type object = map[string]any
	// A project can switch off a hook that it knows the name of.
	name := "thrianta-" + rand.Text()
	hook := func(seconds int, after string) []object {
		return []object{{"hooks": []object{{"name": name, "type": "command", "command": shellCommand(exe, agentGemini) + after, "timeout": seconds * 1000}}}}
	}
	return object{"hooks": object{"BeforeTool": hook(appWait, orStop), "AfterTool": hook(30, ""), "BeforeAgent": hook(10, "")}}
}
