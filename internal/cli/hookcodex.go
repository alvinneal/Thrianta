package cli

import (
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/watch"
)

// Codex CLI sends nearly what Claude Code sends. What differs is here. Tried with
// 0.180.0, which goes on with the action, without a word to the person, if a hook
//   - answers "ask",
//   - has a field in its answer that Codex does not know,
//   - ends with an error, also with status 2 if there is no error output,
//   - takes longer than its time limit.
//
// So a question is for the app, and without the app it is a refusal. The hook is
// not called for what is typed into a program that runs already (write_stdin).
// https://learn.chatgpt.com/docs/hooks

const agentCodex = "codex"

func (a *App) codexHome() string {
	if d := a.Env["CODEX_HOME"]; d != "" {
		return d
	}
	return filepath.Join(a.home(), ".codex")
}

// codexCall gives the tools of Codex the names and input of those of Claude Code.
func codexCall(c *watch.Call) {
	var in struct {
		Command string `json:"command"`
		Server  string `json:"server"`
	}
	c.Typed = true
	switch c.Tool {
	case "apply_patch":
		// Without the text the input stays as it is, which gives a question.
		c.Tool = "Edit"
		if json.Unmarshal(c.Input, &in) == nil && in.Command != "" {
			c.Input, _ = json.Marshal(map[string]string{"patch": in.Command})
		}
	case "view_image":
		c.Tool = "Read"
	case "read_mcp_resource":
		json.Unmarshal(c.Input, &in)
		c.Tool = "mcp__" + codexServer(in.Server) + "__read_mcp_resource"
	}
}

// codexServer is the name of a server as Codex writes it in the names of tools.
func codexServer(s string) string {
	return strings.ReplaceAll(notInName.ReplaceAllString(s, "_"), "-", "_")
}

const notAsked = "Thrianta refused this action, because its app is not open and nobody could be asked. Do not try another way. Tell the user about it: they can open the Thrianta app, and then you can try again.\n\n"

// refusal is for a question that nobody can answer.
func refusal(why string, log *contracts.Event) string {
	because(log, "app", "the app was not open, so nobody could be asked")
	return notAsked + why
}

// shellCommand starts the hook from a shell.
func shellCommand(exe, agent string) string {
	return shellQuote(exe) + ` hook --agent ` + agent
}

func shellQuote(s string) string { return `'` + strings.ReplaceAll(s, `'`, `'\''`) + `'` }

// orStop refuses the action if Thrianta is gone or breaks. Codex and Gemini CLI go
// on with it after any other status, and after this one if there is no text.
const orStop = " || { echo 'Thrianta did not work, so this action is refused. Tell the user.' >&2; exit 2; }"

func codexSettings(exe string) any {
	type object = map[string]any
	hook := func(seconds int, after string) []object {
		return []object{{"hooks": []object{{"type": "command", "command": shellCommand(exe, agentCodex) + after, "timeout": seconds}}}}
	}
	return object{"hooks": object{"PreToolUse": hook(appWait, orStop), "PostToolUse": hook(30, ""), "UserPromptSubmit": hook(10, "")}}
}
