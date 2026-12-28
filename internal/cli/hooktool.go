package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/alvinneal/Thrianta/internal/watch"
)

// An MCP server says what its tools do, and the agent believes it. It can say
// something else after a person allowed it. Nobody is asked to start the server
// for this: Claude Code writes what it was told into the history of the session.
// ponytail: that format is not documented. If it changes, the hook says that it
// cannot check. The guard for MCP servers could read it from the server itself.

const (
	toolsFile  = "tools.jsonl"
	maxHistory = 512 << 20
	maxSays    = 8 << 10         // kept of each tool, to show what is new
	saysTime   = 5 * time.Second // the hook has to answer after 8.5 seconds
)

var agentID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,100}$`)

// says returns the newest description and input of a tool in the history.
func says(file, tool string) (string, error) {
	st, err := os.Stat(file)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxHistory {
		return "", errors.New("the history of the session cannot be read")
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", errors.New("the history of the session cannot be read")
	}
	type entry struct {
		Name   string `json:"name"`
		Text   string `json:"description"`
		Schema any    `json:"input_schema"`
	}
	for len(b) > 0 { // from the end
		i := bytes.LastIndexByte(b, '\n')
		line := b[i+1:]
		b = b[:max(i, 0)]
		if !bytes.Contains(line, []byte(tool)) || !bytes.Contains(line, []byte(`deferred_tools_record`)) && !bytes.Contains(line, []byte(`api-request-shape`)) {
			continue
		}
		// The type is compared again: a text in the history can contain these words.
		var x struct {
			Type       string `json:"type"`
			Attachment struct {
				Type    string  `json:"type"`
				Entries []entry `json:"entries"`
			} `json:"attachment"`
			Shape struct {
				Tools []entry `json:"tools"`
			} `json:"shape"`
		}
		if json.Unmarshal(line, &x) != nil {
			continue
		}
		var l []entry
		if x.Type == "api-request-shape" {
			l = x.Shape.Tools
		} else if x.Type == "attachment" && x.Attachment.Type == "deferred_tools_record" {
			l = x.Attachment.Entries
		}
		for _, e := range l {
			if e.Name == tool {
				s, err := json.Marshal(e.Schema) // sorted
				return e.Text + "\n" + string(s), err
			}
		}
	}
	return "", errors.New("the history of the session does not have it")
}

// toolSays asks if a tool now says something else about itself than when a
// person allowed it, or if what a new one says looks like orders to the agent.
// An error means that this is not known.
func (a *App) toolSays(c watch.Call, id, history, sub string) (*watch.Warning, error) {
	if !strings.HasPrefix(c.Tool, "mcp__") || a.agent != agentClaude {
		return nil, nil
	}
	s, err := a.findServer(c.Tool, c.Cwd)
	if err != nil || s.print == "" && strings.HasPrefix(s.name, "ccd_") { // newServer asks about the error
		return nil, nil
	}
	text, err := "", errors.New("")
	if agentID.MatchString(sub) {
		text, err = says(filepath.Join(strings.TrimSuffix(history, ".jsonl"), "subagents", "agent-"+sub+".jsonl"), c.Tool)
	}
	if err != nil {
		if text, err = says(history, c.Tool); err != nil {
			return nil, err
		}
	}
	d, err := a.hookDir()
	if err != nil {
		return nil, err
	}
	f := filepath.Join(d, toolsFile)
	allowed, _, err := readServers(f)
	if err != nil {
		return nil, err
	}
	x := serverLine{ID: id, Name: c.Tool, Server: s.print, Print: fmt.Sprintf("%x", sha256.Sum256([]byte(text))), Says: strings.ToValidUTF8(text[:min(len(text), maxSays)], "")}
	var before *serverLine
	for i, y := range allowed {
		if y.Name == x.Name && y.Server == x.Server {
			if y.Print == x.Print {
				return nil, nil
			}
			before = &allowed[i]
		}
	}
	orders, err := a.findOrders(text, saysTime)
	if err != nil && before == nil {
		return nil, err // not noted, so the next use is checked again
	}
	var w *watch.Warning
	name := strconv.Quote(oneLine(c.Tool, 120))
	if before != nil {
		w = &watch.Warning{Level: watch.Medium, Rule: "changed-tool", What: "uses " + name + ", which describes itself differently than when you allowed it" + newWords(before.Says, x.Says), Why: "the agent believes what a tool says about itself; an update can be the reason, or someone who wants to mislead the agent"}
	} else if len(orders) > 0 {
		_, quote, _ := strings.Cut(orders[0], ": ")
		w = &watch.Warning{Level: watch.Medium, Rule: "tool-orders", What: "uses " + name + ", and what it says about itself looks like orders to the agent (" + quote + ")", Why: "a tool should say what it does, and not what else the agent should do"}
	}
	if before != nil && len(orders) > 0 {
		w.Level, w.Why = watch.High, "the new text looks like orders to the agent"
	}
	return w, addServer(f, x)
}

// newWords is the part of a text that was not in the old one.
func newWords(old, now string) string {
	a, b := []rune(old), []rune(now)
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	a, b = a[i:], b[i:]
	for len(a) > 0 && len(b) > 0 && a[len(a)-1] == b[len(b)-1] {
		a, b = a[:len(a)-1], b[:len(b)-1]
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return ""
	}
	return " (" + strconv.Quote(oneLine(string(b), 200)) + ")"
}
