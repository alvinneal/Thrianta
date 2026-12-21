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
