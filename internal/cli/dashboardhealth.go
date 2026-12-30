package cli

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
)

// health is one part of the protection on this computer.
type health struct {
	Name  string `json:"name"`
	State string `json:"state"` // good, fix, or off for what does not exist here yet
	Text  string `json:"text"`
	Fix   string `json:"fix"` // a command
}

// health says which parts of the protection work. It changes nothing.
func (a *App) health(p *dashboard) (l []health) {
	add := func(name string, good bool, yes, no, fix string) {
		if good {
			l = append(l, health{Name: name, State: "good", Text: yes})
		} else {
			l = append(l, health{Name: name, State: "fix", Text: no, Fix: fix})
		}
	}
	has := func(words ...string) bool {
		return slices.ContainsFunc(p.Problems, func(x problem) bool {
			return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(x.Title, w) })
		})
	}
	hook, app := a.claudeHook()
	add("Questions before risky actions", hook && !has("switched off"), "Claude Code asks Thrianta before each action.", "Claude Code does not ask Thrianta, so nothing is stopped.", "thrianta hook --app --settings")
	if hook {
		add("Questions in this app", app, "Questions come up here. If the app is closed, the terminal asks.", "Questions are in the terminal only.", "thrianta hook --app --settings")
	}
	_, err := textCheckProgram()
	add("Text check", err == nil, "What agents read is checked for hidden orders, on this computer.", "The program thrianta-textcheck is not beside thrianta, so what agents read is not checked. See docs/TEXTCHECK.md.", "")
	add("Messages from other programs", !a.takesMessages(), "Claude Code refuses them.", "Any program of yours can write to a running session of Claude Code. Set "+inbound+" to refuse in its settings.", "")
	c, err := a.readCheck()
	add("Your agents as you approved them", err == nil && c.Parts != nil && len(c.Changed)+len(c.Failed) == 0, "Nothing has changed since.", "Something changed, or you have not approved them yet.", "thrianta check")
	add("Logs", !has("log of your scans", "log of what agents did"), "Complete. Nobody changed them.", "A log was changed or damaged. See Problems.", "thrianta audit verify")
	add("Scan of this computer", !has("not scanned yet", "The last scan is"), "Last one: "+p.Scan+".", "It is missing, or older than a week.", "thrianta scan")
	l = append(l, health{Name: "Sandbox", State: "off", Text: "Agents work in the real project here. The sandbox, with a copy that you review, is for Linux and not part of this app yet."})
	return l
}

// claudeHook reports whether Claude Code asks Thrianta before an action, and
// whether that uses the desktop app.
func (a *App) claudeHook() (hook, app bool) {
	m, err := readSettings(a.claudeSettings())
	if err != nil {
		return false, false
	}
	var hooks struct {
		PreToolUse []struct {
			Hooks []struct {
				Command string
				Args    []string
			}
		}
	}
	if json.Unmarshal(m["hooks"], &hooks) != nil {
		return false, false
	}
	for _, g := range hooks.PreToolUse {
		for _, h := range g.Hooks {
			if strings.TrimSuffix(filepath.Base(h.Command), ".exe") == "thrianta" && slices.Contains(h.Args, "hook") {
				hook, app = true, app || slices.Contains(h.Args, "--app")
			}
		}
	}
	return hook, app
}
