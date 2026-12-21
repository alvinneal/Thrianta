package discovery

import (
	"fmt"
	"sort"
	"strings"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/discovery/registry"
	"github.com/alvinneal/Thrianta/internal/fsview"
	"github.com/alvinneal/Thrianta/internal/platform"
	"github.com/alvinneal/Thrianta/internal/redact"
)

// Behavioural identification of agents that no registry entry names.
// Every signal is a fact about the process table (no execution, no
// environment reads); the conclusion "this is an agent" is inferred.

// wrapperNames sit between an MCP client and its server (shells, package
// runners). They are skipped when walking up from a server to its client.
var wrapperNames = setOf("sh", "bash", "zsh", "dash", "fish", "ksh", "cmd", "powershell", "pwsh", "env", "nohup", "timeout",
	"npm", "npx", "npx-cli", "npm-cli", "pnpm", "pnpx", "yarn", "bunx", "uv", "uvx", "pipx", "poetry", "pdm", "hatch",
	"docker", "podman", "nerdctl", "conmon", "containerd-shim", "containerd-shim-runc-v2", "tini", "dumb-init")

// infraNames are process managers, terminals and session roots. An MCP server
// whose nearest non-wrapper ancestor is one of these was started by a person
// or a service, not by an agent.
var infraNames = setOf("systemd", "init", "launchd", "sshd", "login", "sudo", "su", "doas", "tmux", "tmux: server", "screen",
	"gnome-terminal-server", "konsole", "kitty", "alacritty", "wezterm-gui", "ghostty", "foot", "xterm", "terminal", "iterm2",
	"windowsterminal", "openconsole", "conhost", "explorer", "services", "svchost", "wininit", "supervisord", "pm2", "runsv", "s6-supervise",
	"gnome-shell", "plasmashell", "kwin_wayland", "xfce4-terminal", "tilix", "terminator", "ptyxis", "zellij")

// agentFrameworks maps command-line tokens (package, module or CLI names)
// to the agent framework they belong to.
var agentFrameworks = map[string]string{
	"claude-agent-sdk": "Claude Agent SDK", "claude_agent_sdk": "Claude Agent SDK", "@anthropic-ai/claude-agent-sdk": "Claude Agent SDK",
	"langgraph": "LangGraph", "langgraph_api": "LangGraph", "langgraph-cli": "LangGraph", "@langchain/langgraph": "LangGraph",
	"langchain": "LangChain", "@langchain/core": "LangChain",
	"crewai":  "CrewAI",
	"autogen": "AutoGen", "autogen_agentchat": "AutoGen", "autogenstudio": "AutoGen", "pyautogen": "AutoGen",
	"@openai/agents": "OpenAI Agents SDK", "openai-agents": "OpenAI Agents SDK",
	"smolagents":  "smolagents",
	"pydantic_ai": "Pydantic AI", "pydantic-ai": "Pydantic AI",
	"llama_index": "LlamaIndex", "llama-index": "LlamaIndex",
	"mastra": "Mastra", "@mastra/core": "Mastra",
	"semantic_kernel": "Semantic Kernel",
	"strands-agents":  "Strands Agents", "strands_agents": "Strands Agents",
	"google-adk": "Google ADK", "google.adk": "Google ADK",
	"letta":     "Letta",
	"agno":      "Agno",
	"mcp-agent": "mcp-agent", "mcp_agent": "mcp-agent",
	"fast-agent": "fast-agent", "fast_agent": "fast-agent",
}

func setOf(s ...string) map[string]bool {
	m := make(map[string]bool, len(s))
	for _, x := range s {
		m[x] = true
	}
	return m
}

// primaryName is what a process "is": the script or module for an
// interpreter, otherwise the executable name.
func primaryName(p platform.Process) string {
	exe := strings.ToLower(stripScriptExt(p.Name))
	if p.Exe != "" {
		exe = strings.ToLower(stripScriptExt(fsview.Base(p.Exe)))
	}
	a0 := ""
	if len(p.Cmdline) > 0 {
		a0 = strings.ToLower(stripScriptExt(fsview.Base(p.Cmdline[0])))
	}
	if isInterpreter(exe) || isInterpreter(a0) || isInterpreter(strings.ToLower(p.Name)) {
		if s := scriptArg(p); s != "" {
			return strings.ToLower(stripScriptExt(fsview.Base(s)))
		}
	}
	if a0 != "" && !isInterpreter(a0) {
		return a0
	}
	return exe
}

// scriptArg returns the script path or "-m module" an interpreter runs.
func scriptArg(p platform.Process) string {
	for i := 1; i < len(p.Cmdline); i++ {
		a := p.Cmdline[i]
		if a == "-m" && i+1 < len(p.Cmdline) {
			return p.Cmdline[i+1]
		}
		if strings.HasPrefix(a, "-") || strings.Contains(a, redact.Marker) {
			continue
		}
		if b := strings.ToLower(fsview.Base(a)); b == "run" || b == "x" || b == "exec" || b == "tool" {
			continue // uv run / bun x / npm exec
		}
		return a
	}
	return ""
}

func isWrapper(p platform.Process) bool { return wrapperNames[primaryName(p)] }

func isInfra(p platform.Process) bool {
	return infraNames[primaryName(p)] || infraNames[strings.ToLower(stripScriptExt(p.Name))] || p.PID <= 1
}

// looksLikeMCP reports whether a process command line names an MCP server.
func looksLikeMCP(p platform.Process) bool {
	if mcpProcessName(p) != "" {
		return true
	}
	for i, a := range p.Cmdline {
		if i > 6 {
			break
		}
		if strings.Contains(strings.ToLower(a), "@modelcontextprotocol/server-") {
			return true
		}
	}
	return false
}

// mcpDisplayName is mcpProcessName extended to @modelcontextprotocol packages.
func mcpDisplayName(p platform.Process) string {
	if n := mcpProcessName(p); n != "" {
		return n
	}
	for _, a := range p.Cmdline {
		la := strings.ToLower(a)
		if i := strings.Index(la, "@modelcontextprotocol/"); i >= 0 {
			n := la[i+len("@modelcontextprotocol/"):]
			if at := strings.Index(n, "@"); at > 0 {
				n = n[:at]
			}
			return n
		}
	}
	return ""
}

// frameworkOf returns the agent framework named on the command line, if any.
// Only the program itself, its script/module and package specs count, so an
// editor opening a file under a framework's directory does not match.
func frameworkOf(p platform.Process) string {
	check := func(tok string) string {
		tok = strings.ToLower(strings.TrimSpace(tok))
		if tok == "" || strings.Contains(tok, redact.Marker) {
			return ""
		}
		cands := []string{tok, stripScriptExt(fsview.Base(tok))}
		for _, sep := range []string{"@", "==", ">=", "~=", "[", ":", "."} {
			if i := strings.Index(tok[1:], sep); i >= 0 {
				cands = append(cands, tok[:i+1])
			}
		}
		for _, c := range cands {
			if f, ok := agentFrameworks[c]; ok {
				return f
			}
		}
		// path inside an installed package: .../site-packages/crewai/... or node_modules/@mastra/core/...
		for _, marker := range []string{"/site-packages/", "/node_modules/", "/dist-packages/"} {
			if i := strings.LastIndex(tok, marker); i >= 0 {
				rest := strings.Split(tok[i+len(marker):], "/")
				if f, ok := agentFrameworks[rest[0]]; ok {
					return f
				}
				if len(rest) > 1 {
					if f, ok := agentFrameworks[rest[0]+"/"+rest[1]]; ok {
						return f
					}
				}
			}
		}
		return ""
	}
	if f := check(primaryName(p)); f != "" {
		return f
	}
	exe := strings.ToLower(stripScriptExt(fsview.Base(firstOr(p.Cmdline, p.Name))))
	if !isInterpreter(exe) && !wrapperNames[exe] && !isInterpreter(strings.ToLower(stripScriptExt(p.Name))) {
		return ""
	}
	for i, a := range p.Cmdline {
		if i == 0 || strings.HasPrefix(a, "-") {
			continue
		}
		if i > 8 {
			break
		}
		if f := check(strings.ReplaceAll(a, "\\", "/")); f != "" {
			return f
		}
	}
	return ""
}

type candidate struct {
	key, name string
	pid       int32
	pids      []int32
	signals   []contracts.Evidence
	proc      *platform.Process
	framework string
}

// toolAgentEntries turns agent binaries from tools.yaml (no registry entry)
// into matchable entries whose identity matches the executable scanner's.
func toolAgentEntries(reg *registry.Registry) []registry.Entry {
	var out []registry.Entry
	for _, t := range reg.Tools {
		if !t.Agent {
			continue
		}
		for _, n := range t.Names {
			// Manual is reused here only to suppress registry-only fields
			// (registry id, hook support) that a tools.yaml name lacks.
			out = append(out, registry.Entry{ID: n, Name: n, Kind: "agent", Manual: true, IdentityKey: n,
				Binaries: []string{n}, ProcessNames: []string{n}, SupportsHooks: "unknown"})
		}
	}
	return out
}

// inferAgents finds agent processes that no registry entry matched and adds
// them to matches/agentOfPID so the descendant pass attaches their servers.
func inferAgents(b *builder, snap platform.ProcessSnapshot, procs map[int32]*platform.Process, pids []int32,
	matches map[string]*agentMatch, agentOfPID map[int32]string, runtimeOfPID map[int32]string) {
	cands := map[string]*candidate{}
	var order []string
	attributed := func(pid int32) bool {
		for i := 0; i < 12 && pid > 0; i++ {
			if _, ok := agentOfPID[pid]; ok {
				return true
			}
			p := procs[pid]
			if p == nil {
				return false
			}
			pid = p.PPID
		}
		return false
	}
	add := func(p *platform.Process, signal contracts.Evidence, framework string) {
		if _, known := agentOfPID[p.PID]; known || isInfra(*p) || isWrapper(*p) || looksLikeMCP(*p) {
			return
		}
		key, name := inferredIdentity(*p)
		c := cands[key]
		if c == nil {
			c = &candidate{key: key, name: name, pid: p.PID, proc: p}
			cands[key] = c
			order = append(order, key)
		}
		if !containsPID(c.pids, p.PID) {
			c.pids = append(c.pids, p.PID)
		}
		for _, s := range c.signals {
			if s.Fact == signal.Fact && s.Ref.PID == signal.Ref.PID {
				return
			}
		}
		c.signals = append(c.signals, signal)
		if framework != "" {
			c.framework = framework
		}
	}

	// 1. MCP clients: the nearest non-wrapper ancestor of an MCP server process
	standalone := map[int32]bool{}
	listening := map[int32]bool{} // HTTP servers are handled by the listener pass
	for _, l := range snap.Listeners {
		listening[l.PID] = true
	}
	for _, pid := range pids {
		p := procs[pid]
		if !looksLikeMCP(*p) || attributed(pid) {
			continue
		}
		cur := procs[p.PPID]
		for i := 0; cur != nil && i < 8 && (isWrapper(*cur) || looksLikeMCP(*cur)); i++ {
			cur = procs[cur.PPID]
		}
		if cur == nil || isInfra(*cur) {
			if parent := procs[p.PPID]; !listening[pid] && (parent == nil || !looksLikeMCP(*parent)) {
				standalone[pid] = true
			}
			continue
		}
		add(cur, pev(scannerProc, fmt.Sprintf("started MCP server process %q (pid %d): it acts as an MCP client", mcpDisplayName(*p), pid), contracts.BasisInferred, cur.PID), "")
	}
	// 2. agent frameworks on the command line
	for _, pid := range pids {
		p := procs[pid]
		if attributed(pid) {
			continue
		}
		if f := frameworkOf(*p); f != "" {
			add(p, pev(scannerProc, "command line runs the "+f+" agent framework", contracts.BasisInferred, pid), f)
		}
	}
	// 3. clients of a local model runtime (e.g. ollama serve)
	portRuntime := map[int]string{}
	for _, l := range snap.Listeners {
		if rt, ok := runtimeOfPID[l.PID]; ok && isLocalAddr(l.Addr) {
			portRuntime[l.Port] = rt
		}
	}
	for _, c := range snap.Conns {
		rt, ok := portRuntime[c.RemotePort]
		if !ok || attributed(c.PID) {
			continue
		}
		cur := procs[c.PID]
		for i := 0; cur != nil && i < 8 && isWrapper(*cur); i++ {
			cur = procs[cur.PPID]
		}
		if cur == nil || runtimeOfPID[cur.PID] != "" {
			continue
		}
		add(cur, pev(scannerProc, fmt.Sprintf("has an open connection to the local model runtime %s (localhost:%d)", rt, c.RemotePort), contracts.BasisInferred, c.PID), "")
	}

	sort.Strings(order)
	for _, key := range order {
		c := cands[key]
		p := c.proc
		e := contracts.NewEntity(contracts.KindAgent, key, c.name)
		e.Status = contracts.StatusRunning
		e.Path = p.Exe
		e.Attributes.Category = "unrecognized"
		if c.framework != "" {
			e.Attributes.Category = "framework:" + c.framework
		}
		e.Attributes.SupportsHooks = "unknown"
		e.Attributes.Command = firstOr(p.Cmdline, p.Name)
		if len(p.Cmdline) > 1 {
			e.Attributes.Args = p.Cmdline[1:]
		}
		sort.Slice(c.pids, func(i, j int) bool { return c.pids[i] < c.pids[j] })
		e.Attributes.PIDs = c.pids
		e.Evidence = append([]contracts.Evidence{pev(scannerProc, "process running; no registry entry or manual registration matches it", contracts.BasisObserved, c.pid)}, c.signals...)
		b.entity(e)
		id := e.ID
		matches[id] = &agentMatch{entityID: id, agentKey: key, name: c.name, pids: c.pids}
		for _, pid := range c.pids {
			agentOfPID[pid] = id
		}
	}

	// MCP servers with no client at all (started from a terminal or service)
	var spids []int32
	for pid := range standalone {
		spids = append(spids, pid)
	}
	sort.Slice(spids, func(i, j int) bool { return spids[i] < spids[j] })
	for _, pid := range spids {
		p := procs[pid]
		name := mcpDisplayName(*p)
		o := contracts.NewEntity(contracts.KindMCPServer, "proc|standalone|"+name, name)
		o.Status = contracts.StatusRunning
		o.Attributes.Command = firstOr(p.Cmdline, p.Name)
		if len(p.Cmdline) > 1 {
			o.Attributes.Args = p.Cmdline[1:]
		}
		o.Attributes.PIDs = []int32{pid}
		o.Evidence = []contracts.Evidence{
			pev(scannerProc, "MCP-like process running with no agent ancestor and no matching config entry", contracts.BasisObserved, pid),
			pev(scannerProc, "identified as an MCP server from its command line", contracts.BasisInferred, pid),
		}
		if l := AnalyzeLauncher(o.Attributes.Command, o.Attributes.Args); l != nil {
			o.Attributes.Launcher, o.Attributes.Unpinned = l, !l.Pinned
		}
		b.entity(o)
	}
}

// inferredIdentity keys an unrecognized agent by its executable and script,
// so it keeps one stable ID across restarts and PIDs.
func inferredIdentity(p platform.Process) (key, name string) {
	exe := p.Exe
	if exe == "" {
		exe = firstOr(p.Cmdline, p.Name)
	}
	exe = strings.TrimSuffix(fsview.Clean(exe), " (deleted)")
	base := strings.ToLower(stripScriptExt(fsview.Base(exe)))
	if isInterpreter(base) || isInterpreter(strings.ToLower(stripScriptExt(p.Name))) {
		if s := scriptArg(p); s != "" {
			s = strings.ReplaceAll(s, "\\", "/")
			return "proc-agent|" + exe + "|" + s, stripScriptExt(fsview.Base(s)) + " (" + base + ")"
		}
	}
	return "proc-agent|" + exe, fsview.Base(exe)
}

func containsPID(s []int32, p int32) bool {
	for _, x := range s {
		if x == p {
			return true
		}
	}
	return false
}
