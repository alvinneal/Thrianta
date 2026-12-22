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

// shellNames are command shells. An interactive one (no -c, no script)
// means a person typed what runs below it.
var shellNames = setOf("sh", "bash", "zsh", "dash", "fish", "ksh", "tcsh", "csh", "nu", "elvish", "xonsh", "cmd", "powershell", "pwsh")

// isInteractiveShell reports a shell a person types into.
func isInteractiveShell(p platform.Process) bool {
	argv := p.Cmdline
	if len(argv) == 0 {
		return shellNames[progName(p.Name)]
	}
	if !shellNames[progName(argv[0])] && !shellNames[progName(p.Name)] {
		return false
	}
	for _, a := range argv[1:] {
		la := strings.ToLower(a)
		if la == "-c" || la == "/c" || la == "-command" || la == "-file" || la == "-encodedcommand" || (strings.HasPrefix(la, "-") && !strings.HasPrefix(la, "--") && strings.Contains(la[1:], "c")) {
			return false
		}
		if !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "/") {
			return false // a script
		}
		if strings.HasPrefix(a, "/") && !strings.EqualFold(a, "/k") && len(a) > 2 {
			return false // bash /path/script.sh
		}
	}
	return true
}

// notAgentNames talk to models or start servers without being agents:
// browsers (web chat UIs), network tools, proxies, build and dev tools.
var notAgentNames = setOf("firefox", "firefox-bin", "firefox-esr", "isolated web co", "web content", "chrome", "chromium", "chromium-browser",
	"google-chrome", "chrome_crashpad_handler", "brave", "brave-browser", "msedge", "microsoft-edge", "safari", "vivaldi", "vivaldi-bin",
	"opera", "epiphany", "webkitwebprocess", "webkitnetworkprocess", "librewolf", "zen", "arc",
	"google chrome", "google chrome canary", "microsoft edge", "brave browser", // macOS names
	"com.apple.webkit.networking", "com.apple.webkit.webcontent", "com.docker.backend",
	"curl", "wget", "http", "https", "xh", "httpie", "nc", "ncat", "socat", "telnet", "ssh", "websocat", "grpcurl",
	"nginx", "caddy", "haproxy", "traefik", "envoy", "docker-proxy", "rootlessport", "slirp4netns", "pasta", "kubectl",
	"nodemon", "tsx", "ts-node", "concurrently", "turbo", "nx", "make", "just", "task", "cargo", "go", "gradle", "mvn",
	"pytest", "watchexec", "entr", "foreman", "overmind", "honcho", "docker-compose", "xargs", "parallel", "time", "nice",
	"ionice", "stdbuf", "flock", "script", "direnv", "mise", "asdf", "devbox", "nix-shell", "conda", "mamba")

var browserNames = setOf("firefox", "firefox-bin", "firefox-esr", "librewolf", "chrome", "chromium", "chromium-browser", "google-chrome",
	"brave", "brave-browser", "msedge", "microsoft-edge", "safari", "vivaldi", "vivaldi-bin", "opera", "epiphany", "zen", "arc",
	"google chrome", "google chrome canary", "microsoft edge", "brave browser", "com.apple.webkit.networking", "com.apple.webkit.webcontent")

// inBrowser reports a process that belongs to a web browser: a chat page
// in a browser talking to a local model is not an agent on this machine.
func inBrowser(p *platform.Process, procs map[int32]*platform.Process) bool {
	for i := 0; p != nil && i < 8; i++ {
		if browserNames[primaryName(*p)] || browserNames[strings.ToLower(stripScriptExt(p.Name))] {
			return true
		}
		p = procs[p.PPID]
	}
	return false
}

func isNotAgent(p platform.Process) bool {
	return notAgentNames[primaryName(p)] || notAgentNames[strings.ToLower(stripScriptExt(p.Name))]
}

// infraNames are process managers, terminals and session roots. An MCP server
// whose nearest non-wrapper ancestor is one of these was started by a person
// or a service, not by an agent.
var infraNames = setOf("systemd", "init", "launchd", "sshd", "login", "sudo", "su", "doas", "tmux", "tmux: server", "screen",
	"gnome-terminal-server", "konsole", "kitty", "alacritty", "wezterm-gui", "ghostty", "foot", "xterm", "terminal", "iterm2",
	"windowsterminal", "openconsole", "conhost", "explorer", "services", "svchost", "wininit", "supervisord", "pm2", "runsv", "s6-supervise",
	"gnome-shell", "plasmashell", "kwin_wayland", "xfce4-terminal", "tilix", "terminator", "ptyxis", "zellij",
	"kgx", "gnome-console", "blackbox", "mate-terminal", "lxterminal", "qterminal", "sakura", "terminology", "yakuake", "guake",
	"tilda", "cosmic-term", "rio", "st", "urxvt", "rxvt", "warp", "hyper", "tabby", "wezterm", "wezterm-mux-server", "contour",
	"systemd-run", "cron", "crond", "anacron", "atd", "launchctl", "taskhostw", "taskeng")

// agentFrameworks maps command-line tokens (package, module or CLI names)
// to the agent framework they belong to.
var agentFrameworks = map[string]string{
	"claude-agent-sdk": "Claude Agent SDK", "claude_agent_sdk": "Claude Agent SDK", "@anthropic-ai/claude-agent-sdk": "Claude Agent SDK",
	"langgraph": "LangGraph", "langgraph_api": "LangGraph", "langgraph_cli": "LangGraph", "langgraph-cli": "LangGraph", "@langchain/langgraph": "LangGraph",
	"langchain": "LangChain", "@langchain/core": "LangChain",
	"crewai": "CrewAI", "crewai_cli": "CrewAI",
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

// looksLikeMCP reports whether a process runs an MCP server.
func looksLikeMCP(p platform.Process) bool { return mcpProcessName(p) != "" }

// mcpDisplayName is the server name shown for an MCP-like process.
func mcpDisplayName(p platform.Process) string { return mcpProcessName(p) }

// runnerNames start a package or command given as an argument; the verbs
// say which subcommand does so ("" means the runner always does).
var runnerVerbs = map[string]map[string]bool{
	"npx": nil, "npx-cli": nil, "bunx": nil, "pnpx": nil, "uvx": nil,
	"npm": setOf("exec", "x"), "npm-cli": setOf("exec", "x"), "pnpm": setOf("exec", "dlx"), "yarn": setOf("dlx", "exec"),
	"pipx": setOf("run"), "poetry": setOf("run"), "pdm": setOf("run"), "hatch": setOf("run"), "rye": setOf("run"), "pixi": setOf("run", "exec"),
	"docker": setOf("run", "exec"), "podman": setOf("run", "exec"), "nerdctl": setOf("run", "exec"),
}

// runnerValueFlags take a value. For the package flags the value is itself
// something that runs.
var (
	runnerValueFlags = setOf("-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "-w", "--workdir", "--network", "--mount",
		"--label", "-l", "--env-file", "--entrypoint", "-u", "--user", "--platform", "--python", "--index-url", "--cache-dir", "-c", "--call")
	runnerPackageFlags = setOf("--package", "--from", "--with")
)

func progName(s string) string {
	return strings.TrimPrefix(strings.ToLower(stripScriptExt(fsview.Base(strings.ReplaceAll(s, "\\", "/")))), "-")
}

// runTargets returns what a process runs: the program itself, or for an
// interpreter its script or module, for a package runner the package, for
// a container CLI the image. Shells return nothing: their children show
// what they run.
func runTargets(p platform.Process) []string {
	argv := p.Cmdline
	if len(argv) == 0 {
		argv = []string{p.Name}
	}
	prog := progName(argv[0])
	exe := ""
	if p.Exe != "" {
		exe = progName(p.Exe)
	}
	if isInterpreter(prog) || isInterpreter(exe) || isInterpreter(strings.ToLower(p.Name)) {
		s := scriptArg(p)
		if s == "" {
			return nil
		}
		if _, ok := runnerVerbs[progName(s)]; ok { // node .../npx-cli.js pkg
			for i, a := range argv {
				if a == s {
					return runnerTargets(progName(s), argv[i+1:])
				}
			}
		}
		return []string{s}
	}
	if _, ok := runnerVerbs[prog]; ok {
		return runnerTargets(prog, argv[1:])
	}
	if shellNames[prog] || wrapperNames[prog] {
		return nil
	}
	return []string{argv[0]}
}

func runnerTargets(prog string, args []string) []string {
	verbs := runnerVerbs[prog]
	var out []string
	started := verbs == nil
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flag, val, hasVal := strings.Cut(a, "=")
			if runnerPackageFlags[flag] || (flag == "-p" && (prog == "npx" || prog == "npm")) {
				if hasVal {
					out = append(out, val)
				} else if i+1 < len(args) {
					out = append(out, args[i+1])
					i++
				}
			} else if runnerValueFlags[flag] && !hasVal {
				i++
			}
			continue
		}
		if !started {
			if verbs[a] {
				started = true
			} else if prog != "docker" && prog != "podman" && prog != "nerdctl" {
				return out // npm install, poetry add, ...: nothing is run
			} else if a == "container" {
				continue // docker container run
			} else {
				return out
			}
			continue
		}
		out = append(out, a)
		if len(out) >= 2 {
			break
		}
	}
	return out
}

// mcpTargetName returns a server name if a run target is named like an MCP
// server: a word "mcp" (mcp-server-time, weather_mcp, mcp), a name ending in
// mcp (fastmcp), or an @modelcontextprotocol/server-* package. MCP tools
// that are clients, like the MCP Inspector, are not servers.
func mcpTargetName(t string) string {
	t = strings.ReplaceAll(t, "\\", "/")
	lt := strings.ToLower(t)
	if strings.Contains(lt, "@modelcontextprotocol/inspector") || strings.Contains(lt, "mcp-inspector") {
		return ""
	}
	if i := strings.Index(lt, "@modelcontextprotocol/server-"); i >= 0 {
		n := lt[i+len("@modelcontextprotocol/"):]
		n, _, _ = strings.Cut(n, "/")
		if at := strings.Index(n, "@"); at > 0 {
			n = n[:at]
		}
		return n
	}
	name := func(seg string) string {
		seg = strings.ToLower(stripScriptExt(seg))
		if at := strings.LastIndex(seg, "@"); at > 0 {
			seg = seg[:at] // pkg@1.2.3
		}
		if i := strings.Index(seg, "=="); i > 0 {
			seg = seg[:i]
		}
		seg, _, _ = strings.Cut(seg, ":") // image:tag
		return seg
	}
	segs := strings.Split(strings.TrimRight(t, "/"), "/")
	base := name(segs[len(segs)-1])
	if hasMCPWord(base) {
		return base
	}
	// a script inside a project or package named like a server:
	// .../weather_mcp/server.py, .../mcp-server-x/dist/index.js
	for i := len(segs) - 2; i >= 0 && i >= len(segs)-3; i-- {
		d := name(segs[i])
		if hasMCPWord(d) {
			return d
		}
		if d != "dist" && d != "build" && d != "src" && d != "bin" && d != "lib" && d != "out" {
			break
		}
	}
	return ""
}

func hasMCPWord(s string) bool {
	if strings.HasSuffix(s, ".txt") || strings.HasSuffix(s, ".log") || strings.HasSuffix(s, ".md") || strings.HasSuffix(s, ".json") {
		return false
	}
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') }) {
		switch {
		case w == "mcp", w == "modelcontextprotocol":
			return true
		case strings.HasSuffix(w, "mcp") && len(w) <= 12: // fastmcp, githubmcp
			return true
		case strings.HasPrefix(w, "mcp") && setOf("server", "servers", "srv", "proxy", "gateway", "bridge", "remote")[w[3:]]:
			return true
		}
	}
	return false
}

// frameworkOf returns the agent framework a process runs, if any. Only what
// the process runs counts (its program, script, module or package), so
// "pip install crewai" or an editor opening a framework's file does not.
func frameworkOf(p platform.Process) string {
	check := func(tok string) string {
		tok = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(tok, "\\", "/")))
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
	for _, t := range runTargets(p) {
		if f := check(t); f != "" {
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
		if _, known := agentOfPID[p.PID]; known || isInfra(*p) || isWrapper(*p) || isNotAgent(*p) || isInteractiveShell(*p) || looksLikeMCP(*p) {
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
		// walk up past wrappers, dev tools and the server's own helpers; an
		// interactive shell on the way means a person started the server
		cur := procs[p.PPID]
		for i := 0; cur != nil && i < 8 && !isInteractiveShell(*cur) && (isWrapper(*cur) || isNotAgent(*cur) || looksLikeMCP(*cur)); i++ {
			cur = procs[cur.PPID]
		}
		if cur == nil || isInfra(*cur) || isInteractiveShell(*cur) {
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
		if cur == nil || runtimeOfPID[cur.PID] != "" || isNotAgent(*cur) || isInteractiveShell(*cur) || inBrowser(cur, procs) {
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
