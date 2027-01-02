package cli

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// GitHub Copilot CLI sends what Claude Code sends if the names of the events are
// written as Claude Code writes them. What differs is here. Tried with 1.0.129, which
// does not do all that its documentation says:
// https://docs.github.com/en/copilot/reference/hooks-reference

const (
	agentClaude  = "claude"
	agentCopilot = "copilot"
	copilotStore = "store_memory"
)

// Tools of Copilot itself that do nothing outside of the session.
var copilotOwn = map[string]bool{
	"Glob": true, "TodoWrite": true, "AskUserQuestion": true, "Agent": true, "Task": true, "WebSearch": true, "report_intent": true,
	"task": true, "list_agents": true, "read_agent": true, "write_agent": true, "skill": true, "sql": true, "session_store_sql": true,
	"read_bash": true, "stop_bash": true, "list_bash": true, "fetch_copilot_cli_documentation": true, copilotStore: true, "vote_memory": true,
}

// copilotTool gives a tool of an MCP server the name that Claude Code would give
// it. Copilot writes "server-tool".
func (a *App) copilotTool(tool, cwd string) (string, error) {
	switch {
	case copilotOwn[tool], slices.Contains([]string{"Bash", "Read", "Write", "Edit", "Grep", "WebFetch"}, tool):
		return tool, nil
	case strings.HasPrefix(tool, "github-mcp-server-"): // a part of Copilot
		return "mcp__github-mcp-server__" + strings.TrimPrefix(tool, "github-mcp-server-"), nil
	}
	l, err := a.serverSettings(cwd)
	if err != nil {
		return tool, err
	}
	best := ""
	for _, s := range l {
		if strings.HasPrefix(tool, s.name+"-") && len(s.name) > len(best) {
			best = s.name
		}
	}
	if best == "" {
		return "mcp__" + tool, nil // of a plugin, or one that is not known here
	}
	return "mcp__" + best + "__" + tool[len(best)+1:], nil
}

func (a *App) agentName() string {
	switch a.agent {
	case agentCopilot:
		return "copilot-cli"
	case agentCodex:
		return "codex-cli"
	case agentGemini:
		return "gemini-cli"
	case agentAntigravity:
		return "antigravity-cli"
	}
	return "claude-code"
}

func (a *App) copilotHome() string {
	if d := a.Env["COPILOT_HOME"]; d != "" {
		return d
	}
	return filepath.Join(a.home(), ".copilot")
}

// copilotReply gives an answer the form that Copilot wants, and what the person
// should see. There is one JSON object at most: Copilot also knows lines of the
// type "progress", but then ignores the answer if it started the hook without a
// shell, and does the action without a question.
func copilotReply(reply map[string]any) (answer map[string]any, person string) {
	person, _ = reply["systemMessage"].(string)
	h, ok := reply["hookSpecificOutput"].(map[string]string)
	if !ok {
		return nil, person
	}
	answer = map[string]any{"hookSpecificOutput": h} // VS Code reads the same settings and wants this one
	for _, k := range []string{"permissionDecision", "permissionDecisionReason", "additionalContext"} {
		if h[k] != "" {
			answer[k] = h[k]
		}
	}
	if h["permissionDecision"] != "" && person != "" {
		answer["permissionDecisionReason"] = h["permissionDecisionReason"] + "\n" + person
	}
	return answer, person
}

// copilotWarning is shown to the person: Copilot does that with the error output
// of a hook that ends with status 2, but only after an action that went well.
// Before one it is a refusal, and after a failure it goes to the agent.
type copilotWarning string

func (w copilotWarning) Error() string { return string(w) }

// rootSession is the session that a subagent belongs to. In Copilot it has one of
// its own, so what the others did would not be known.
func (a *App) rootSession(id, parent string) string {
	if parent == "" || parent == id {
		return id
	}
	d, err := a.hookDir()
	if err != nil {
		return parent
	}
	d = filepath.Join(d, "sessions")
	file := func(id string) string { return filepath.Join(d, fmt.Sprintf("%x.root", sha256.Sum256([]byte(id)))) }
	root := parent
	if st, err := os.Lstat(file(parent)); err == nil && st.Mode().IsRegular() && st.Size() < 1000 {
		if b, err := os.ReadFile(file(parent)); err == nil && len(b) > 0 {
			root = string(b)
		}
	}
	if _, err := os.Lstat(file(id)); err != nil && secureDataDir(d) == nil {
		os.WriteFile(file(id), []byte(root), 0o600)
	}
	return root
}

func copilotSettings(exe string) any {
	type object = map[string]any
	hook := func(seconds int) []object {
		return []object{{"type": "command", "matcher": "*", "exec": exe, "args": []string{"hook", "--agent", agentCopilot}, "timeoutSec": seconds}}
	}
	return object{"version": 1, "hooks": object{"PreToolUse": hook(10), "PostToolUse": hook(30), "PostToolUseFailure": hook(30), "UserPromptSubmit": hook(10)}}
}
