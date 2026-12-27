package cli

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
)

// GitHub Copilot CLI sends what Claude Code sends if the names of the events are
// written as Claude Code writes them. What differs is here. Written from its
// documentation of December 2026, and not tried with the program itself:
// https://docs.github.com/en/copilot/reference/hooks-reference

const (
	agentClaude  = "claude"
	agentCopilot = "copilot"
)

// Tools of Copilot itself that do nothing outside of the session.
var copilotOwn = map[string]bool{"Glob": true, "TodoWrite": true, "AskUserQuestion": true, "Agent": true, "Task": true, "WebSearch": true, "report_intent": true}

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
	if a.agent == agentCopilot {
		return "copilot-cli"
	}
	return "claude-code"
}

func (a *App) copilotHome() string {
	if d := a.Env["COPILOT_HOME"]; d != "" {
		return d
	}
	return filepath.Join(a.home(), ".copilot")
}

// copilotReply writes an answer as Copilot wants it. It has no message to the
// person only, but shows lines of the type "progress".
func copilotReply(reply map[string]any) [][]byte {
	var out [][]byte
	if s, ok := reply["systemMessage"].(string); ok {
		b, _ := json.Marshal(map[string]string{"type": "progress", "message": s})
		out = append(out, b)
	}
	if h, ok := reply["hookSpecificOutput"].(map[string]string); ok {
		flat := map[string]any{"hookSpecificOutput": h} // VS Code reads the same settings and wants this one
		for _, k := range []string{"permissionDecision", "permissionDecisionReason", "additionalContext"} {
			if h[k] != "" {
				flat[k] = h[k]
			}
		}
		b, _ := json.Marshal(flat)
		out = append(out, b)
	}
	return out
}

func copilotSettings(exe string) any {
	type object = map[string]any
	hook := func(seconds int) []object {
		return []object{{"type": "command", "matcher": "*", "exec": exe, "args": []string{"hook", "--agent", agentCopilot}, "timeoutSec": seconds}}
	}
	return object{"version": 1, "hooks": object{"PreToolUse": hook(10), "PostToolUse": hook(30), "PostToolUseFailure": hook(30)}}
}
