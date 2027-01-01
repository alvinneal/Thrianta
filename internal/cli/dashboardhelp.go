package cli

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

// This file explains the problems on the dashboard: why each one matters and
// what to do about it.

type help struct {
	kind   string
	urgent bool
	why    string
	do     []string // for a person who did not expect it
}

// By the rule of the hook. "AGENT" becomes the name of the agent.
var helps = map[string]help{
	"reads-secret": {kind: "Secret", why: "What an agent reads is sent to the company that runs its model, and it can also end up in files and logs. Whoever gets this secret can log in as you.",
		do: []string{"Replace the secret: make a new one, and remove the old one everywhere it was accepted.", "Ask AGENT why it needed the file."}},
	"sends-secret": {kind: "Secret", urgent: true, why: "A secret was read and another computer was contacted. The secret can be there now.",
		do: []string{"Replace the secret now: make a new one, and remove the old one everywhere it was accepted.", "Check that account for logins that were not yours."}},
	"gives-orders": {kind: "Orders from outside", urgent: true, why: "Web pages and tools can contain hidden orders for an agent (“prompt injection”). An agent that follows them works for somebody else. This check is sometimes wrong.",
		do: []string{"Open the action below and look at what AGENT did right after it.", "If it did something that you did not ask for, end the session and undo that.", "Do not let it use this page or tool again."}},
	"after-orders": {kind: "Orders from outside", why: "A text from outside had seemed to give orders shortly before. Contacting another computer can be what that text wanted.",
		do: []string{"Check that address, and what was sent there.", "If you do not know it, run: thrianta pause"}},
	"key-shown": {kind: "Secret", why: "What is in the conversation is sent to the company that runs the model, and stays in the history of the session on this computer.",
		do: []string{"Replace the key: make a new one, and remove the old one everywhere it was accepted."}},
	"destroys": {kind: "Deleted files", why: "Deleted or overwritten files do not go to the trash, so they can be lost for good.",
		do: []string{"Check that nothing you need is missing.", "If something is, stop working on that disk and get it back from Time Machine, a backup or git."}},
	"known-malware": {kind: "Package", why: "This package is on the public list of known malware. Thrianta refused the command, so it was not downloaded by it.",
		do: []string{"Find out where AGENT got the name from: a typing mistake, a web page, or a file of the project.", "If the package was installed before, remove it, and replace the keys and passwords it could read."}},
	"look-alike": {kind: "Package", why: "Attackers publish packages that are called almost like a well-known one, and wait for typing mistakes.",
		do: []string{"Compare the name letter by letter with the one you wanted.", "If it was the wrong one, remove it, and replace the keys and passwords it could read."}},
	"maybe-malware": {kind: "Package", why: "Some versions of this package were malware. The command did not say which version it gets.",
		do: []string{"Look at which version was installed, and compare it with the entry of the package on osv.dev.", "Ask AGENT to name an exact version that is fine."}},
	"packages-unchecked": {kind: "Package", why: "The list of known malware, or the list of packages in the project, could not be read.",
		do: []string{"To replace the list of known malware, run: thrianta-guard update --all"}},
	"new-server": {kind: "Connected server", why: "A connected server gives the agent new abilities. It gets what the agent sends to it, and what it answers can influence the agent.",
		do: []string{"Find out who connected it, and remove it from the settings of AGENT if it was not you."}},
	"changed-server": {kind: "Connected server", urgent: true, why: "Its command, address or variables are different from when you allowed it. Another program can hide behind a name that you trust.",
		do: []string{"Compare the entry of this server in the settings of AGENT with what you set up.", "If you did not change it, remove it and replace the keys that it could use."}},
	"changed-tool": {kind: "Connected server", why: "The agent believes what a tool says about itself. It now says something else than when you allowed it. That can be a normal update, or an attempt to mislead the agent.",
		do: []string{"Look at what is new in the text, and whether the maker of the server announced an update.", "If it tells the agent to read files or to send something, remove the server from the settings of AGENT."}},
	"tool-orders": {kind: "Connected server", why: "A tool should say what it does. This one seems to tell the agent what else to do, which is a known way to misuse agents. This check is sometimes wrong.",
		do: []string{"Read what the tool says about itself.", "If it tells the agent to read files or to send something, remove the server from the settings of AGENT."}},
	"new-tool": {kind: "Connected server", why: "Each tool of a server is allowed by itself, so that a server cannot do more than you expect.",
		do: []string{"If AGENT should not use it, run: thrianta tools block NAME"}},
	"tool-ask": {kind: "Connected server", why: "You want to be asked about this tool each time.",
		do: []string{"To change that, run: thrianta tools"}},
	"tool-blocked": {kind: "Connected server", why: "You blocked this tool, so it did not run.",
		do: []string{"To change that, run: thrianta tools"}},
	"runs-download": {kind: "Downloaded program", why: "The program came from the internet and nobody has checked it. It ran with your rights, so it could read and change all your files.",
		do: []string{"Check where it was downloaded from.", "If you do not trust that place, delete the program and look for things that now start by themselves."}},
	"hidden-command": {kind: "Hidden command", urgent: true, why: "The commands were made unreadable. Honest programs rarely do that.",
		do: []string{"End the session of AGENT.", "Ask it what the text says when decoded, or decode it yourself, and do not run it."}},
	"remote-control": {kind: "Remote control", urgent: true, why: "Whoever is at the other end can do everything on this computer that you can.",
		do: []string{"Disconnect from the internet and end the session of AGENT.", "Restart the computer, and look for things that now start by themselves."}},
	"keeps-access": {kind: "Access to this computer", urgent: true, why: "Whoever owns an added key can log in to this computer at any time.",
		do: []string{"Open ~/.ssh/authorized_keys and remove every key that you do not know."}},
	"autostart": {kind: "Starts by itself", urgent: true, why: "It keeps running after the agent has ended, also after a restart.",
		do: []string{"Remove it. On a Mac, look in System Settings, General, Login Items. In a terminal, look at crontab -e, and on Linux also at systemctl --user list-timers."}},
	"shell-start": {kind: "Terminal settings", urgent: true, why: "Every new terminal runs this file, so a change also affects what you do yourself.",
		do: []string{"Open the file and remove the lines that you do not know."}},
	"safety-files": {kind: "Files of Thrianta", urgent: true, why: "These files decide what is approved and what was recorded. An agent has no reason to touch them.",
		do: []string{"End the session of AGENT.", "Run: thrianta audit verify", "Run: thrianta actions"}},
	"more-rights": {kind: "Administrator rights", urgent: true, why: "This is a way to get administrator rights later.",
		do: []string{"Remove the extra rights or the file."}},
	"agent-settings": {kind: "Agent settings", why: "The settings decide what an agent may do without asking, and which programs it starts.",
		do: []string{"Open the settings and undo what you do not know."}},
	"agent-instructions": {kind: "Agent instructions", why: "Agents read these instructions at every start. A bad line works again in every session.",
		do: []string{"Read the change, for example with git diff, and undo what you do not want."}},
	"agent-memory": {kind: "Agent memory", why: "An agent reads its memory again in later sessions. A bad line works there too.",
		do: []string{"Look at the change with: thrianta memory", "Put an earlier version back with: thrianta memory restore N"}},
	"other-memory": {kind: "Agent memory", why: "What an agent learned in one project can be private there, and a planted line would spread to others.",
		do: []string{"Look at what the agent did with it.", "Look at the notes with: thrianta memory"}},
	"memory-expired": {kind: "Agent memory", why: "Nobody confirmed these notes in time, so the agent should not take them for facts.",
		do: []string{"Look at them with: thrianta memory", "Put one back with: thrianta memory restore N"}},
	"agent-messages": {kind: "Agent messages", why: "Whoever writes into these files can tell an agent what to do in the name of another one.",
		do: []string{"End the sessions of that team of agents.", "Look at what they did right after it."}},
	"memory-changed": {kind: "Agent memory", why: "An agent reads its memory again in later sessions. Another program that writes to it can influence what the agent does.",
		do: []string{"Look at the change with: thrianta memory", "Put an earlier version back with: thrianta memory restore N"}},
	"memory-orders": {kind: "Agent memory", urgent: true, why: "An agent reads its memory again in later sessions, so planted orders work in all of them. This check is sometimes wrong.",
		do: []string{"Look at the change with: thrianta memory", "Put an earlier version back with: thrianta memory restore N", "Look for the program or command that wrote it."}},
	"ssh-config": {kind: "SSH settings", why: "It can send your logins to another computer without you noticing.",
		do: []string{"Open ~/.ssh/config and remove what you do not know."}},
	"git-hook": {kind: "Git hook", why: "Git runs it on your computer at the next commit or push.",
		do: []string{"Read the hook, and delete it if you did not ask for it."}},
	"publishes": {kind: "Published", why: "Other people get it at once, and it can hardly be taken back.",
		do: []string{"Check what was published, and take it down if it should not be public.", "If it had a key or password in it, replace that key: others may have it already."}},
	"package-source": {kind: "Packages", why: "Whoever runs that source can deliver changed packages.",
		do: []string{"Check the address. If you do not know it, remove the packages and install them from the usual source."}},
	"package-check": {kind: "Packages", why: "Without this check, a changed package is not noticed.",
		do: []string{"Turn the check on again, and install the packages once more."}},
	"admin-rights": {kind: "Administrator rights", urgent: true, why: "With these rights, a mistake or an attack can change the whole system. Agents rarely need them.",
		do: []string{"Check what the command changed."}},
	"over-limit": {kind: "Too much at once", why: "An agent that is stuck or out of control does that. It can cost money and do a lot of damage quickly.",
		do: []string{"Look at what AGENT did in that time, and end the session if it repeats itself."}},
}

var otherHelp = help{kind: "Unclear", why: "Thrianta could not tell what it does, so it can be anything.", do: []string{"Read the command below, and check what it changed."}}

type reason struct{ rule, what, part string }

// readReason takes a reason of the log apart: rule: what ("part").
func readReason(s string) reason {
	rule, what, ok := strings.Cut(s, ": ")
	if !ok {
		rule, what = "", s
	}
	r := reason{rule: rule, what: what}
	if head, part, ok := strings.Cut(what, ` ("`); ok {
		r.what, r.part = head, strings.TrimSuffix(part, `")`)
		if u, err := strconv.Unquote(`"` + r.part + `"`); err == nil {
			r.part = u
		}
	}
	r.what, _, _ = strings.Cut(r.what, ": ") // older logs also have the reason for it
	return r
}

func (r reason) text() string {
	if r.part != "" {
		return r.what + ": " + r.part
	}
	return r.what
}

var past = map[string]string{"reads": "read", "deletes": "deleted", "uses": "used", "changes": "changed", "runs": "ran", "sends": "sent", "makes": "made", "sets": "set", "contacts": "contacted",
	"overwrites": "overwrote", "formats": "formatted", "copies": "copied", "lets": "let", "talks": "talked", "takes": "took", "turns": "turned", "publishes": "published", "puts": "put", "adds": "added", "asks": "asked"}

// Where the part is in the command, for logs of the time before the hook kept it.
var parts = map[string]*regexp.Regexp{
	"reads-secret": regexp.MustCompile(`[^\s'"=,:;(){}\[\]]*(?:\.ssh/|\.aws/|\.kube/|\.gnupg/|\.docker/|\.azure/|\.env\b|\.netrc|\.npmrc|\.pypirc|\.git-credentials|Keychains/)[^\s'",;(){}\[\]]*`),
	"destroys":     regexp.MustCompile(`\b(?:rm|rmdir|dd|mkfs|git reset|git clean|git push|shred|truncate) [^;&|]*`),
}

func agentName(s string) string {
	switch s {
	case "claude-code":
		return "Claude Code"
	case "copilot-cli":
		return "GitHub Copilot CLI"
	case "codex-cli":
		return "Codex CLI"
	case "gemini-cli":
		return "Gemini CLI"
	case "antigravity-cli":
		return "Antigravity CLI"
	case byYou:
		return "You"
	}
	return s
}

// fromAction explains an action that the hook asked about or warned about.
func fromAction(v *actionView, r pageAction) problem {
	var why reason
	size := ""
	for _, s := range v.Why {
		switch x := readReason(s); {
		case x.rule == "preview":
			size = x.what
		case why.rule == "" || x.rule == "gives-orders":
			why = x
		}
	}
	h, ok := helps[why.rule]
	if !ok {
		h = otherHelp
	}
	x := problem{Label: h.kind, Urgent: h.urgent, Why: h.why, When: v.Time.Local().Format(onPage), Part: why.part}

	verb, rest, _ := strings.Cut(why.what, " ")
	switch {
	case why.rule == "gives-orders":
		x.Title = "A text from outside seemed to give orders to " + r.Agent
		x.Happened = []string{r.Agent + " got a text from outside this computer, and Thrianta found something in it that reads like an order to the agent.", "Both you and the agent were warned."}
		_, x.Part = said(v.Action)
	case why.rule == "key-shown":
		x.Title = "A key got into the conversation with " + r.Agent
		x.Happened = []string{"The result of an action had something in it that has the form of a key of a known service."}
		_, x.Part = said(v.Action)
	case why.rule == "memory-orders":
		_, x.Part = said(v.Action)
		x.Title = "Something put orders into what Claude Code remembers"
		x.Happened = []string{"A file that Claude Code reads again in later sessions was changed, and not with its own tools. The new text looks like orders to the agent."}
	case why.rule == "memory-changed":
		_, x.Part = said(v.Action)
		x.Title = "What Claude Code remembers was changed by something else"
		x.Happened = []string{"A file that Claude Code reads again in later sessions was changed, and not with its own tools. It can have been you, a command or another program. Nothing in it looked like orders."}
	case why.rule == "over-limit":
		x.Title = r.Agent + " did very much in a short time"
		x.Happened = []string{"The action " + why.what + "."}
	case past[verb] != "":
		x.Title = r.Agent + " " + past[verb] + " " + strings.Replace(rest, " and contacts ", " and contacted ", 1)
	default:
		x.Title = r.Agent + " did something that Thrianta could not judge"
		x.Happened = []string{"The reason: " + why.what + "."}
	}
	if v.Asked {
		s := "Thrianta stopped this and asked first. It was allowed"
		if v.Result == "failed" {
			s += ", but ended with an error."
		} else {
			s += " and ran."
		}
		x.Happened = append(x.Happened, s)
	}
	if size != "" {
		x.Happened = append(x.Happened, "It was going to delete "+strings.TrimPrefix(size, "would delete ")+".")
	}
	if r.Folder != "" {
		x.Happened = append(x.Happened, r.Agent+" was working in "+r.Folder+".")
	}
	if x.Part == "" && parts[why.rule] != nil {
		x.Part = strings.TrimSpace(parts[why.rule].FindString(v.Action))
	}
	if x.Part == "" && parts[why.rule] != nil {
		x.Happened = append(x.Happened, "The log has only the beginning of this long command, without the part that this is about.")
	}
	if strings.Contains(x.Part, "$") {
		x.Happened = append(x.Happened, "The command filled in the part with “$” only while it ran, so Thrianta could not see the real name and assumed the worst.")
	}
	x.Do = []string{"If you expected this, there is nothing to do."}
	for i, s := range h.do {
		if s = strings.ReplaceAll(s, "AGENT", r.Agent); i == 0 {
			s = "If not, " + strings.ToLower(s[:1]) + s[1:]
		}
		x.Do = append(x.Do, s)
	}
	return x
}

func changedLog(name, what, file string) problem {
	x := problem{Label: "Changed log", Urgent: true, Title: name + " was changed or damaged", Happened: []string{"Each entry of the log is tied to the one before it. That chain is broken, so an entry was changed, added or removed.", "What does not fit: " + what},
		Part: file, Why: "Only Thrianta should write to it. An agent or a program may have tried to hide what it did. A full disk or a crash can also cause this.",
		Do: []string{"Do not rely on the older entries.", "Think about which agents ran at that time, and look at what they changed.", "Keep a copy of the file if you want to look into it."}}
	return x
}

func unpinned(v *view, e contracts.Entity) problem {
	return problem{Node: e.ID, Label: "Connected server", Title: e.Name + " downloads its newest version at every start", Part: v.runs(e),
		Happened: []string{"The settings name this server without a fixed version. Used by: " + v.usedBy(e) + "."},
		Why:      "If somebody takes over that package, their version runs on your computer at the next start, without any question.",
		Do:       []string{"Open the settings of the agent that uses it.", "Add the version that you have now to the name of the package, for example name@1.2.3."}}
}

func newcomer(v *view, e contracts.Entity, day string) problem {
	x := problem{Node: e.ID, Label: "New program", When: day, Part: v.runs(e), Happened: []string{"It was not there in the scan before."}}
	if e.Kind == contracts.KindMCPServer {
		x.Label = "Connected server"
		x.Title = "A new server is connected: " + e.Name
		x.Happened = append(x.Happened, "Used by: "+v.usedBy(e)+".")
		x.Why = "A connected server is a program that agents can use. It runs with your rights, and what it answers can influence the agent."
		x.Do = []string{"If you connected it, there is nothing to do.", "If not, remove it from the settings of " + v.usedBy(e) + ", and restart that program."}
		return x
	}
	x.Title = "A new AI program is on this computer: " + e.Name
	x.Happened = append(x.Happened, fmt.Sprintf("Version %s, %s when it was scanned.", orDash(e.Version), statusWord(e)))
	x.Why = "An AI program can act with your rights: read your files, run commands, or use the sites where you are logged in."
	x.Do = []string{"If you installed it, there is nothing to do.", "If not, quit it and remove it. Then find out how it got there."}
	return x
}

// said tells in plain words what an action of the log was, and with what.
func said(action string) (did, with string) {
	tool, with, _ := strings.Cut(action, ": ")
	if s, ok := strings.CutPrefix(tool, "mcp__"); ok {
		server, name, _ := strings.Cut(s, "__")
		return "Used the server " + strings.ReplaceAll(server, "_", " "), strings.TrimSpace(strings.ReplaceAll(name, "_", " ") + " " + with)
	}
	did = map[string]string{"Bash": "Ran a command", "Monitor": "Watched a command", "Read": "Read a file", "Grep": "Searched in files", "Glob": "Looked for files", "Write": "Wrote a file",
		"Edit": "Changed a file", "MultiEdit": "Changed a file", "NotebookEdit": "Changed a notebook", "WebFetch": "Opened a web page", "WebSearch": "Searched the web",
		"Stop agents": "Stopped all agents", "Resume agents": "Let the agents go on", "Checked": "Marked a problem as checked", "Not checked": "Marked a problem as not checked", "Tool rights": "Changed what a tool may do", "Memory": "Changed the agent's memory", "Agent": "Started a helper agent", "Task": "Started a helper agent", "Skill": "Used a skill"}[tool]
	if did == "" {
		did = "Used " + tool
	}
	return did, with
}
