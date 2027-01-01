package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/alvinneal/Thrianta/internal/discovery"
	"github.com/alvinneal/Thrianta/internal/redact"
	"github.com/alvinneal/Thrianta/internal/watch"
)

const (
	serversFile = "servers.jsonl"
	maxServers  = 8 << 20
	maxSettings = 64 << 20
)

// server is where the tools of an MCP server come from, as far as the settings
// of Claude Code say. print is empty for those that are not in the settings,
// such as connectors of claude.ai and the servers of plugins.
type server struct {
	name, print, starts string
}

// serverLine is a line of the file with the servers that a person allowed: one
// with a name when the hook asked, and one with only its ID when it then ran.
type serverLine struct {
	ID    string `json:"id"`
	Name  string `json:"name,omitempty"`
	Print string `json:"print,omitempty"`
	// Only of tools: the server's print, and what the tool says about itself.
	Server string `json:"server,omitempty"`
	Says   string `json:"says,omitempty"`
}

var notInName = regexp.MustCompile(`[^a-zA-Z0-9_-]`)

// serverSetting is a server in the settings of an agent.
type serverSetting struct {
	name, from string
	raw        json.RawMessage
}

func (a *App) home() string {
	if h := a.Env["HOME"]; h != "" {
		return h
	}
	h, _ := os.UserHomeDir()
	return h
}

// serverSettings reads the settings again each time: a project can change them.
func (a *App) serverSettings(cwd string) ([]serverSetting, error) {
	project := a.Env["CLAUDE_PROJECT_DIR"] // the agent can be in another folder by now
	if project == "" || a.agent == agentCodex || a.agent == agentAntigravity {
		project = cwd
	}
	var all []serverSetting
	add := func(from string, raw json.RawMessage) error {
		var l map[string]json.RawMessage
		if len(raw) == 0 {
			return nil
		}
		if err := json.Unmarshal(raw, &l); err != nil {
			return err
		}
		for _, n := range slices.Sorted(maps.Keys(l)) {
			name := notInName.ReplaceAllString(n, "_")
			if a.agent == agentCodex {
				name = codexServer(n)
			}
			all = append(all, serverSetting{name, from, l[n]})
		}
		return nil
	}
	// Maps, because Go takes a field for the same in upper and lower case.
	var projects map[string]map[string]json.RawMessage
	file, shared := filepath.Join(a.home(), ".claude.json"), []string{".mcp.json"}
	if d := a.Env["CLAUDE_CONFIG_DIR"]; d != "" {
		file = filepath.Join(d, ".claude.json")
	}
	if a.agent == agentCopilot {
		file, shared = filepath.Join(a.copilotHome(), "mcp-config.json"), []string{".mcp.json", ".github/mcp.json", ".vscode/mcp.json"}
	}
	if a.agent == agentCodex {
		file, shared = filepath.Join(a.codexHome(), "config.toml"), []string{".codex/config.toml"}
	}
	if a.agent == agentGemini {
		file, shared = filepath.Join(a.geminiHome(), "settings.json"), []string{".gemini/settings.json"}
	}
	if a.agent == agentAntigravity {
		file, shared = filepath.Join(a.antigravityHome(), "mcp_config.json"), []string{".agents/mcp_config.json"}
	}
	user, err := readSettings(file)
	if err != nil {
		return nil, err
	}
	if a.agent == agentCodex {
		err = add("", user["mcp_servers"])
		user = nil // its "projects" are something else
		if err != nil {
			return nil, err
		}
	}
	if err := add("", user["mcpServers"]); err != nil {
		return nil, err
	}
	if len(user["projects"]) > 0 {
		if err := json.Unmarshal(user["projects"], &projects); err != nil {
			return nil, err
		}
	}
	for d := filepath.Clean(project); ; d = filepath.Dir(d) {
		if err := add(d, projects[filepath.ToSlash(d)]["mcpServers"]); err != nil {
			return nil, err
		}
		for _, f := range shared {
			f = filepath.Join(d, filepath.FromSlash(f))
			if f == file {
				continue
			}
			m, err := readSettings(f)
			if err != nil {
				return nil, err
			}
			if a.agent == agentCodex {
				m = map[string]json.RawMessage{"servers": m["mcp_servers"]}
			}
			if err := errors.Join(add(d, m["mcpServers"]), add(d, m["servers"])); err != nil {
				return nil, err
			}
		}
		if d == filepath.Dir(d) {
			return all, nil
		}
	}
}

func (a *App) findServer(tool, cwd string) (server, error) {
	all, err := a.serverSettings(cwd)
	if err != nil {
		return server{}, err
	}
	rest := strings.TrimPrefix(tool, "mcp__")
	name, _, _ := strings.Cut(rest, "__")
	for _, e := range all {
		// The name can have "__" in it, to look like a tool of another server.
		if strings.HasPrefix(rest, e.name+"__") && len(e.name) > len(name) {
			name = e.name
		}
	}
	s := server{name: name}
	h := sha256.New()
	for _, e := range all {
		if e.name != name {
			continue
		}
		var x map[string]any
		if err := json.Unmarshal(e.raw, &x); err != nil {
			return server{}, err
		}
		if t := starts(x); !strings.Contains(s.starts, t) {
			s.starts = strings.TrimPrefix(s.starts+" or "+t, " or ")
		}
		// A new password is not a new server.
		for _, k := range []string{"env", "headers", "http_headers"} {
			m, _ := x[k].(map[string]any)
			for n, v := range m {
				if t, _ := v.(string); k != "env" || redact.IsSecretName(n) || redact.LooksLikeSecretValue(t) {
					m[n] = nil
				}
			}
		}
		b, err := json.Marshal([]any{e.from, x}) // "./server" is another program in another project
		if err != nil {
			return server{}, err
		}
		h.Write(append(b, '\n'))
		s.print = fmt.Sprintf("%x", h.Sum(nil))
	}
	return s, nil
}

func readSettings(f string) (map[string]json.RawMessage, error) {
	st, err := os.Stat(f)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxSettings {
		return nil, errors.New("not a usable settings file")
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return nil, err
	}
	if filepath.Ext(f) == ".toml" {
		var x map[string]any
		if toml.Unmarshal(b, &x) != nil { // its error can quote a secret
			return nil, errors.New("the settings in " + filepath.Base(f) + " cannot be read")
		}
		if b, err = json.Marshal(x); err != nil {
			return nil, err
		}
	}
	var m map[string]json.RawMessage
	if err = json.Unmarshal(b, &m); err != nil { // some agents allow comments in it
		err = json.Unmarshal(discovery.StripJSONC(b), &m)
	}
	return m, err
}

// starts says what a server is, without secrets.
func starts(x map[string]any) string {
	u, _ := x["url"].(string)
	for _, k := range []string{"httpUrl", "serverUrl"} { // of Gemini CLI and Antigravity
		if s, _ := x[k].(string); s != "" {
			u = s
		}
	}
	if u != "" {
		u, _ = redact.URL(u)
		return "connects to " + strconv.Quote(oneLine(u, 200))
	}
	command, _ := x["command"].(string)
	argv := []string{command}
	l, _ := x["args"].([]any)
	for _, a := range l {
		argv = append(argv, fmt.Sprint(a))
	}
	argv, _ = redact.Args(argv)
	return "starts " + strconv.Quote(oneLine(strings.Join(argv, " "), 200))
}

func (a *App) serversPath() (string, error) {
	d, err := a.hookDir()
	return filepath.Join(d, serversFile), err
}

func readServers(f string) (allowed []serverLine, open map[string]serverLine, err error) {
	open = map[string]serverLine{}
	st, err := os.Lstat(f)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, open, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxServers {
		return nil, nil, errors.New("not a usable file with the known servers")
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return nil, nil, err
	}
	for l := range bytes.Lines(b) {
		var x serverLine
		if json.Unmarshal(l, &x) != nil {
			continue
		}
		if x.Name != "" {
			open[x.ID] = x
		} else if y, ok := open[x.ID]; ok {
			allowed = append(allowed, y)
			delete(open, x.ID)
		}
	}
	return allowed, open, nil
}

func addServer(f string, x serverLine) error {
	if err := secureDataDir(filepath.Dir(f)); err != nil {
		return err
	}
	return appendLine(f, x)
}

// newServer asks about a server that nobody has allowed yet, or that is now set
// up in another way.
func (a *App) newServer(c watch.Call, id string) (*watch.Warning, error) {
	if !strings.HasPrefix(c.Tool, "mcp__") {
		return nil, nil
	}
	s, err := a.findServer(c.Tool, c.Cwd)
	if err != nil {
		return nil, err
	}
	if s.print == "" && strings.HasPrefix(s.name, "ccd_") { // part of the desktop app
		return nil, nil
	}
	f, err := a.serversPath()
	if err != nil {
		return nil, err
	}
	allowed, _, err := readServers(f)
	if err != nil {
		return nil, err
	}
	w := &watch.Warning{Level: watch.Medium, Rule: "new-server", What: "uses the connected server " + strconv.Quote(oneLine(s.name, 80)) + " for the first time", Why: "allow it only if you know who connected it"}
	for _, x := range allowed {
		switch {
		case x.Name == s.name && x.Print == s.print:
			return nil, nil
		case x.Name == s.name:
			w.Level, w.Rule = watch.High, "changed-server"
			w.What = "uses the connected server " + strconv.Quote(oneLine(s.name, 80)) + ", which is not set up as when you allowed it"
			w.Why = "its command, address or variables are others, so another program can be behind a name you know"
		case w.Rule == "new-server" && alike(x.Name, s.name):
			w.Level = watch.High
			w.Why = "its name looks like " + strconv.Quote(x.Name) + ", which you know, and it is another one"
		}
	}
	if s.starts != "" {
		w.What += ", which " + s.starts
	}
	return w, addServer(f, serverLine{ID: id, Name: s.name, Print: s.print})
}

// serverRan notes that a person allowed a server.
func (a *App) serverRan(tool, id string) {
	if !strings.HasPrefix(tool, "mcp__") {
		return
	}
	d, err := a.hookDir()
	if err != nil {
		return
	}
	// What was asked about counts, and not what the settings say by now.
	for _, f := range []string{serversFile, toolsFile, usedFile} {
		f = filepath.Join(d, f)
		if _, open, err := readServers(f); err == nil && open[id].Name != "" {
			addServer(f, serverLine{ID: id})
		}
	}
}

var sameLook = strings.NewReplacer("0", "o", "1", "l", "i", "l", "-", "", "_", "", "rn", "m")

// alike reports whether one name can be taken for another: they look the same, or
// one letter is different, missing, added, or swapped with the next.
func alike(a, b string) bool {
	a, b = sameLook.Replace(strings.ToLower(a)), sameLook.Replace(strings.ToLower(b))
	if a == b {
		return true
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	if len(a) < 5 || len(b)-len(a) > 1 {
		return false
	}
	i := 0
	for i < len(a) && a[i] == b[i] {
		i++
	}
	if len(a) < len(b) {
		return a[i:] == b[i+1:]
	}
	return a[i+1:] == b[i+1:] || i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
}
