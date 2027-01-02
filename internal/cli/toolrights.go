package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/watch"
)

// Each tool has its own right, so that a server cannot do more than a person
// expected when they allowed it. A new tool gets a question first, one that
// sends or deletes gets one each time, and a person can change that.
// ponytail: the hook enforces this, so it holds for calls of the agent. What a
// server does by itself needs a sandbox around it.

const (
	usedFile   = "toolsused.jsonl"  // like serversFile: tools that a person let run
	rightsFile = "tool-rights.json" // name: right
	rightAllow = "allow"
	rightAsk   = "ask"
	rightBlock = "block"
)

// Tools of Claude Code itself. They have rules of their own, so they can be
// restricted here and not allowed.
var ownTools = []string{"Bash", "Monitor", "Read", "Grep", "Write", "Edit", "NotebookEdit", "WebFetch", "WebSearch"}

var toolName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,200}$`)

func (a *App) toolRights() (file string, m map[string]string, err error) {
	d, err := a.hookDir()
	if err != nil {
		return "", nil, err
	}
	file = filepath.Join(d, rightsFile)
	raw, err := readSettings(file)
	if err != nil {
		return file, nil, err
	}
	m = map[string]string{}
	for n, v := range raw {
		var r string
		if json.Unmarshal(v, &r) != nil || r != rightAllow && r != rightAsk && r != rightBlock {
			return file, nil, errors.New("the file with the rights of the tools is damaged")
		}
		m[n] = r
	}
	return file, m, nil
}

// rightOf returns the right of a tool, or else that of its server.
func rightOf(m map[string]string, tool string) string {
	if r := m[tool]; r != "" {
		return r
	}
	best := ""
	for n := range m {
		if strings.HasPrefix(n, "mcp__") && strings.HasPrefix(tool, n+"__") && len(n) > len(best) {
			best = n
		}
	}
	if r := m[best]; r != rightAllow { // a server cannot be allowed as a whole
		return r
	}
	return ""
}

func blockedTool(tool string) string {
	return "The user blocked the tool " + strconv.Quote(oneLine(tool, 120)) + " with Thrianta. Do not try to do the same in another way. Tell the user what you wanted to do. Only the user can change this, with: thrianta tools"
}

// newTool asks about a tool that nobody has allowed yet, or that a person wants
// to be asked about. known says that there is a question about its server
// already, which is enough. An allowed tool that sends or deletes is not asked
// about again only because of its name.
func (a *App) newTool(c watch.Call, id, right string, l []watch.Warning) ([]watch.Warning, error) {
	name := strconv.Quote(oneLine(c.Tool, 120))
	if right == rightAsk {
		l = append(l, watch.Warning{Level: watch.Medium, Rule: "tool-ask", What: "uses " + name + ", and you want to be asked each time", Why: "you set it so with: thrianta tools"})
	}
	if !strings.HasPrefix(c.Tool, "mcp__") {
		return l, nil
	}
	s, err := a.findServer(c.Tool, c.Cwd)
	if err != nil || s.print == "" && strings.HasPrefix(s.name, "ccd_") { // newServer asks about the error
		return l, nil
	}
	if right == rightAllow {
		l = slices.DeleteFunc(l, func(w watch.Warning) bool { return strings.HasPrefix(w.What, watch.ToolThat) })
	}
	d, err := a.hookDir()
	if err != nil {
		return l, err
	}
	for _, f := range []string{usedFile, toolsFile} {
		used, _, err := readServers(filepath.Join(d, f))
		if err != nil {
			return l, err
		}
		if slices.ContainsFunc(used, func(x serverLine) bool {
			return x.Name == c.Tool && (f == usedFile && x.Print == s.print || f == toolsFile && x.Server == s.print)
		}) {
			return l, nil
		}
	}
	asked := slices.ContainsFunc(l, func(w watch.Warning) bool { return w.Rule == "new-server" || w.Rule == "changed-server" })
	if right == "" && !asked {
		l = append(l, watch.Warning{Level: watch.Medium, Rule: "new-tool", What: "uses " + name + " for the first time, a tool of a connected server that you know", Why: "you allow each tool by itself, so that a server cannot do more than you expect"})
	}
	return l, addServer(filepath.Join(d, usedFile), serverLine{ID: id, Name: c.Tool, Print: s.print})
}

func (a *App) cmdTools(args []string) error {
	fs := a.flags("tools")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	file, rights, err := a.toolRights()
	if err != nil {
		return err
	}
	known, err := a.knownTools(filepath.Dir(file))
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return a.listTools(rights, known)
	}
	right := pos[0]
	if len(pos) < 2 || !slices.Contains([]string{rightAllow, rightAsk, rightBlock, "reset"}, right) {
		return usageError{"tools: use it alone, or with allow, ask, block or reset and the names of tools"}
	}
	var names []string
	for _, n := range pos[1:] {
		if !slices.Contains(ownTools, n) && !strings.HasPrefix(n, "mcp__") {
			n = "mcp__" + n
		}
		if !toolName.MatchString(n) {
			return usageError{"tools: " + strconv.Quote(n) + " cannot be the name of a tool"}
		}
		isServer := slices.ContainsFunc(known, func(k string) bool { return strings.HasPrefix(k, n+"__") })
		if right == rightAllow && (slices.Contains(ownTools, n) || isServer || strings.Count(n, "__") < 2) {
			return usageError{"tools: only a single tool of a connected server can be allowed, such as weather__get_forecast"}
		}
		if !slices.Contains(ownTools, n) && !slices.Contains(known, n) && !isServer {
			fmt.Fprintf(a.Err, "Note: no agent has used %s yet, so check the name.\n", n)
		}
		names = append(names, n)
	}
	if err := a.setTools(file, rights, names, right); err != nil {
		return err
	}
	for _, n := range names {
		fmt.Fprintf(a.Out, "%s: %s\n", n, rightWords(right, n))
	}
	return nil
}

func (a *App) setTools(file string, rights map[string]string, names []string, right string) error {
	for _, n := range names {
		if rights[n] = right; right == "reset" {
			delete(rights, n)
		}
	}
	b, err := json.MarshalIndent(rights, "", "  ")
	if err != nil {
		return err
	}
	if err := secureDataDir(filepath.Dir(file)); err != nil {
		return err
	}
	if err := replaceFile(file, append(b, '\n')); err != nil {
		return err
	}
	for _, n := range names {
		e := contracts.Event{Actor: byYou + ":-", Action: actionRan, Resource: "Tool rights: " + right + " " + n, Decision: contracts.DecisionNone}
		if note := a.record(e); note != "" {
			fmt.Fprintln(a.Err, note)
		}
	}
	return nil
}

// replaceFile never leaves half a file, and does not write through a link.
func replaceFile(file string, text []byte) error {
	f, err := os.CreateTemp(filepath.Dir(file), ".thrianta-*") // only for the user
	if err != nil {
		return err
	}
	_, err = f.Write(text)
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(f.Name(), file)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// knownTools are those that a person let run.
func (a *App) knownTools(dir string) ([]string, error) {
	names := map[string]bool{}
	for _, f := range []string{usedFile, toolsFile} {
		used, _, err := readServers(filepath.Join(dir, f))
		if err != nil {
			return nil, err
		}
		for _, x := range used {
			names[x.Name] = true
		}
	}
	return slices.Sorted(maps.Keys(names)), nil
}

func (a *App) listTools(rights map[string]string, known []string) error {
	type row struct {
		Name  string `json:"name"`
		Right string `json:"right,omitempty"` // empty: nobody changed it
		Used  bool   `json:"used"`
	}
	rows := []row{}
	for _, n := range slices.Compact(slices.Sorted(slices.Values(slices.Concat(known, slices.Collect(maps.Keys(rights)))))) {
		rows = append(rows, row{n, rightOf(rights, n), slices.Contains(known, n)})
	}
	if a.json {
		return a.printJSON(rows)
	}
	if len(rows) == 0 {
		fmt.Fprintln(a.Out, "No agent has used a tool of a connected server yet. Each one gets a question at its first use.")
		return nil
	}
	w := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "TOOL\tWHAT HAPPENS")
	for _, x := range rows {
		fmt.Fprintf(w, "%s\t%s\n", strings.TrimPrefix(x.Name, "mcp__"), rightWords(x.Right, x.Name))
	}
	w.Flush()
	fmt.Fprintln(a.Out, "\nEvery other tool of a connected server gets a question at its first use.\nTo change it: thrianta tools allow|ask|block|reset NAME...\nask and block also take a whole server, or a tool of Claude Code itself: "+strings.Join(ownTools, ", "))
	return nil
}

func rightWords(right, name string) string {
	switch right {
	case rightBlock:
		return "blocked"
	case rightAsk:
		return "you are asked each time"
	case rightAllow:
		return "allowed, also if its name says that it sends or deletes"
	}
	if slices.Contains(ownTools, name) {
		return "the normal rules"
	}
	if watch.Risky(name) {
		return "you are asked each time, because its name says that it sends or deletes"
	}
	return "asked about once"
}
