package discovery

import (
	"context"
	"strings"
	"testing"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/platform"
)

func runProcs(t *testing.T, snap platform.ProcessSnapshot) *Result {
	t.Helper()
	in, _ := fixtureInput(t, "linux")
	in.Procs = platform.StaticProcessLister{Snapshot: snap}
	r, err := Run(context.Background(), in, DefaultScanners())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func proc(pid, ppid int32, exe string, argv ...string) platform.Process {
	name := exe
	if i := strings.LastIndex(exe, "/"); i >= 0 {
		name = exe[i+1:]
	}
	return platform.Process{PID: pid, PPID: ppid, Name: name, Exe: exe, Cmdline: argv}
}

func agentsByCategory(r *Result) map[string]contracts.Entity {
	out := map[string]contracts.Entity{}
	for _, e := range r.Entities {
		if e.Kind == contracts.KindAgent {
			out[e.Name] = e
		}
	}
	return out
}

func TestInferUnknownAgents(t *testing.T) {
	r := runProcs(t, platform.ProcessSnapshot{
		Processes: []platform.Process{
			proc(1, 0, "/usr/lib/systemd/systemd", "/sbin/init"),
			proc(10, 1, "/usr/bin/tmux", "tmux"),
			proc(11, 10, "/usr/bin/bash", "bash"),
			// custom python agent -> sh -> npx -> MCP server
			proc(20, 11, "/usr/bin/python3.12", "python3", "/home/alice/bots/triage.py", "--token", "tcanary_ARG_90"),
			proc(21, 20, "/usr/bin/dash", "sh", "-c", "npx -y @modelcontextprotocol/server-github"),
			proc(22, 21, "/usr/bin/node", "node", "/usr/lib/node_modules/npm/bin/npx-cli.js", "-y", "@modelcontextprotocol/server-github"),
			proc(23, 22, "/usr/bin/node", "node", "/home/alice/.npm/_npx/1/node_modules/.bin/mcp-server-github"),
			// framework app
			proc(30, 11, "/home/alice/app/.venv/bin/python", "python", "-m", "crewai", "run"),
			proc(31, 11, "/usr/bin/node", "node", "/home/alice/svc/node_modules/@mastra/core/dist/server.js"),
			// local model client
			proc(40, 11, "/usr/bin/python3", "python3", "summarize.py"),
			proc(500, 1, "/usr/local/bin/ollama", "/usr/local/bin/ollama", "serve"),
			// tools.yaml agent running
			proc(60, 11, "/home/alice/.local/pipx/venvs/aider-chat/bin/python", "python", "/home/alice/.local/bin/aider"),
			// MCP server started by hand from a terminal
			proc(70, 11, "/usr/bin/uvx", "uvx", "mcp-server-time"),
			// must NOT become agents
			proc(80, 11, "/usr/bin/vim", "vim", "/home/alice/src/langchain/agent.py"),
			proc(81, 11, "/usr/bin/python3", "python3", "-m", "http.server"),
			proc(82, 11, "/usr/bin/curl", "curl", "localhost:8080"),
		},
		Listeners: []platform.Listener{{PID: 500, Addr: "127.0.0.1", Port: 11434}},
		Conns:     []platform.Conn{{PID: 40, RemoteAddr: "127.0.0.1", RemotePort: 11434}, {PID: 82, RemoteAddr: "127.0.0.1", RemotePort: 8080}},
	})
	ag := agentsByCategory(r)

	tri, ok := ag["triage (python3.12)"]
	if !ok || tri.Status != contracts.StatusRunning || tri.Attributes.Category != "unrecognized" {
		t.Fatalf("custom MCP client not identified: %+v", tri)
	}
	if !hasFact(tri, "acts as an MCP client") {
		t.Errorf("missing MCP client evidence: %+v", tri.Evidence)
	}
	for _, e := range tri.Evidence[1:] {
		if e.Basis != contracts.BasisInferred {
			t.Errorf("signal must be inferred: %+v", e)
		}
	}
	srv := find(r, contracts.KindMCPServer, "mcp-server-github")
	if srv == nil || srv.Status != contracts.StatusRunning {
		t.Fatalf("server under unknown agent: %+v", srv)
	}
	if !hasEdge(r, tri.ID, contracts.RelLaunches, srv.ID) {
		t.Error("no launches edge from inferred agent to its server")
	}
	if c := ag["crewai (python)"]; c.Attributes.Category != "framework:CrewAI" {
		t.Errorf("crewai: %+v", c)
	}
	if c := ag["server (node)"]; c.Attributes.Category != "framework:Mastra" {
		t.Errorf("mastra: %+v", ag)
	}
	if s := ag["summarize (python3)"]; !hasFact(s, "local model runtime Ollama") {
		t.Errorf("local model client: %+v", s)
	}
	if a := ag["aider"]; a.Status != contracts.StatusRunning {
		t.Errorf("tools.yaml agent not marked running: %+v", a)
	}
	if s := find(r, contracts.KindMCPServer, "mcp-server-time"); s == nil || s.Status != contracts.StatusRunning || !s.Attributes.Unpinned {
		t.Errorf("standalone server: %+v", s)
	}
	for name := range ag {
		for _, bad := range []string{"vim", "http", "curl", "bash", "tmux", "sh", "npx", "node", "ollama"} {
			if strings.HasPrefix(name, bad) {
				t.Errorf("false positive agent %q", name)
			}
		}
	}
	if find(r, contracts.KindMCPServer, "server-github") != nil {
		t.Error("npx wrapper reported as a separate server")
	}
	if len(ag["triage (python3.12)"].Attributes.Args) == 0 || strings.Contains(strings.Join(ag["triage (python3.12)"].Attributes.Args, " "), "tcanary_") {
		t.Errorf("args must be kept and redacted: %v", ag["triage (python3.12)"].Attributes.Args)
	}
}

func TestInferredIdentityStable(t *testing.T) {
	snap := func(pid int32) platform.ProcessSnapshot {
		return platform.ProcessSnapshot{Processes: []platform.Process{
			proc(1, 0, "/sbin/init", "init"),
			proc(pid, 1, "/usr/bin/python3", "python3", "-m", "langgraph_api"),
		}}
	}
	a := agentsByCategory(runProcs(t, snap(100)))["langgraph_api (python3)"]
	b := agentsByCategory(runProcs(t, snap(9999)))["langgraph_api (python3)"]
	if a.ID == "" || a.ID != b.ID {
		t.Fatalf("identity must not depend on pid: %q vs %q", a.ID, b.ID)
	}
}

func TestFrameworkMatching(t *testing.T) {
	cases := map[string]platform.Process{
		"Claude Agent SDK": proc(1, 0, "/usr/bin/node", "node", "/x/node_modules/@anthropic-ai/claude-agent-sdk/cli.js"),
		"LangGraph":        proc(1, 0, "/usr/bin/langgraph", "langgraph", "dev"),
		"AutoGen":          proc(1, 0, "/usr/bin/python3", "python3", "-m", "autogen_agentchat.main"),
		"Pydantic AI":      proc(1, 0, "/usr/bin/uvx", "uvx", "pydantic-ai==0.4"),
		"OpenAI Agents SDK": proc(1, 0, `C:/Program Files/nodejs/node.exe`, "node.exe",
			`C:\app\node_modules\@openai\agents\dist\index.js`),
		"": proc(1, 0, "/usr/bin/less", "less", "/usr/lib/python3/site-packages/crewai/README.md"),
	}
	for want, p := range cases {
		if got := frameworkOf(p); got != want {
			t.Errorf("frameworkOf(%v) = %q, want %q", p.Cmdline, got, want)
		}
	}
}

func hasFact(e contracts.Entity, sub string) bool {
	for _, ev := range e.Evidence {
		if strings.Contains(ev.Fact, sub) {
			return true
		}
	}
	return false
}

func hasEdge(r *Result, from string, rel contracts.Relation, to string) bool {
	for _, e := range r.Edges {
		if e.From == from && e.Relation == rel && e.To == to {
			return true
		}
	}
	return false
}

// Everyday processes that only mention MCP, a framework or a model must not
// become agents or MCP servers.
func TestHeuristicFalsePositives(t *testing.T) {
	r := runProcs(t, platform.ProcessSnapshot{
		Processes: []platform.Process{
			proc(1, 0, "/usr/lib/systemd/systemd", "/sbin/init"),
			proc(5, 1, "/usr/bin/kgx", "kgx"),
			proc(10, 5, "/usr/bin/bash", "bash"),
			// files and commands that merely mention mcp
			proc(11, 10, "/usr/bin/vim", "vim", "mcp-notes.txt"),
			proc(12, 10, "/usr/bin/tail", "tail", "-f", "/var/log/mcp-server.log"),
			proc(13, 10, "/usr/bin/grep", "grep", "-r", "mcp", "."),
			proc(14, 10, "/usr/bin/git", "git", "clone", "https://github.com/x/mcp-server-demo"),
			proc(15, 10, "/usr/bin/mcpelauncher-client", "mcpelauncher-client"),
			// installing a framework is not running it
			proc(20, 10, "/usr/bin/python3", "python3", "-m", "pip", "install", "crewai", "langchain"),
			proc(21, 10, "/usr/bin/uv", "uv", "pip", "install", "langgraph"),
			proc(22, 10, "/usr/bin/node", "node", "/usr/lib/node_modules/npm/bin/npm-cli.js", "install", "@mastra/core"),
			proc(23, 10, "/usr/bin/python3", "python3", "train.py", "--model", "langchain"),
			// a person starts an MCP server from an IDE terminal: the IDE is not its client
			proc(30, 1, "/opt/idea/bin/idea", "idea"),
			proc(31, 30, "/usr/bin/zsh", "/usr/bin/zsh", "-i"),
			proc(32, 31, "/usr/bin/node", "node", "/home/alice/weather_mcp/server.js"),
			// a dev tool restarting a server while a person develops it
			proc(40, 10, "/usr/bin/node", "node", "/home/alice/proj/node_modules/.bin/nodemon", "server.js"),
			proc(41, 40, "/usr/bin/node", "node", "/home/alice/proj/mcp-server-notes/dist/index.js"),
			// web UI and curl talking to the local model
			proc(50, 1, "/usr/lib64/firefox/firefox", "firefox"),
			proc(51, 50, "/usr/lib64/firefox/firefox", "/usr/lib64/firefox/firefox", "-contentproc"),
			proc(52, 10, "/usr/bin/curl", "curl", "localhost:11434/api/tags"),
			proc(500, 1, "/usr/local/bin/ollama", "/usr/local/bin/ollama", "serve"),
			// the MCP Inspector is an MCP client tool, not a server and not an agent
			proc(60, 10, "/usr/bin/node", "node", "/home/alice/.npm/_npx/9/node_modules/.bin/mcp-inspector"),
		},
		Listeners: []platform.Listener{{PID: 500, Addr: "127.0.0.1", Port: 11434}},
		Conns:     []platform.Conn{{PID: 51, RemoteAddr: "127.0.0.1", RemotePort: 11434}, {PID: 52, RemoteAddr: "127.0.0.1", RemotePort: 11434}},
	})
	for _, e := range r.Entities {
		if e.Kind == contracts.KindAgent && e.Origin == contracts.OriginDetected && strings.HasPrefix(e.IdentityKey, "proc-agent|") {
			t.Errorf("false positive agent %q: %v", e.Name, e.Evidence)
		}
	}
	servers := map[string]bool{}
	for _, e := range r.Entities {
		if e.Kind == contracts.KindMCPServer && e.Status == contracts.StatusRunning {
			servers[e.Name] = true
		}
	}
	for _, bad := range []string{"mcp-notes", "mcp-server", "mcp", "mcp-server-demo", "mcpelauncher-client", "mcp-inspector"} {
		if servers[bad] {
			t.Errorf("false positive MCP server %q", bad)
		}
	}
	// the servers people started are real and reported as standalone
	for _, good := range []string{"weather_mcp", "mcp-server-notes"} {
		if !servers[good] {
			t.Errorf("missed standalone server %q (have %v)", good, servers)
		}
	}
}

func TestRunTargets(t *testing.T) {
	cases := []struct {
		p    platform.Process
		want string
	}{
		{proc(1, 0, "/usr/bin/docker", "docker", "run", "-i", "--rm", "-e", "GITHUB_TOKEN", "ghcr.io/github/github-mcp-server"), "github-mcp-server"},
		{proc(1, 0, "/usr/bin/uvx", "uvx", "--from", "git+https://x/y", "mcp-server-git"), "mcp-server-git"},
		{proc(1, 0, "/usr/bin/npx", "npx", "-y", "@modelcontextprotocol/server-filesystem@2025.1.1", "/home"), "server-filesystem"},
		{proc(1, 0, "/usr/bin/python3", "python3", "-m", "mcp_server_fetch"), "mcp_server_fetch"},
		{proc(1, 0, "/usr/bin/fastmcp", "fastmcp", "run", "server.py"), "fastmcp"},
		{proc(1, 0, "/usr/bin/npx", "npx", "-y", "mcp-remote", "https://example.com/mcp"), "mcp-remote"},
		{proc(1, 0, "/usr/bin/npm", "npm", "install", "mcp-server-x"), ""},
		{proc(1, 0, "/usr/bin/docker", "docker", "pull", "mcp/github"), ""},
		{proc(1, 0, "/usr/bin/less", "less", "mcp.md"), ""},
	}
	for _, c := range cases {
		if got := mcpProcessName(c.p); got != c.want {
			t.Errorf("mcpProcessName(%v) = %q, want %q", c.p.Cmdline, got, c.want)
		}
	}
}
