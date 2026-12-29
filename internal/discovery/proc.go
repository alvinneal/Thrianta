package discovery

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/discovery/registry"
	"github.com/alvinneal/Thrianta/internal/fsview"
	"github.com/alvinneal/Thrianta/internal/platform"
	"github.com/alvinneal/Thrianta/internal/redact"
)

const scannerProc = "process"

// ProcessScanner marks running agents, executables and MCP servers from a
// process-table snapshot (no execution), and adds observed edges.
type ProcessScanner struct{}

func (ProcessScanner) Name() string { return scannerProc }

var interpreters = map[string]bool{"node": true, "nodejs": true, "bun": true, "deno": true, "python": true, "python3": true, "pythonw": true, "uv": true, "ruby": true}

var versionedInterp = regexp.MustCompile(`^(python|pythonw|pypy|ruby|node|nodejs)[0-9]*(\.[0-9]+)*$`)

// isInterpreter reports whether a lower-case program name is a script
// interpreter, including versioned names (python3.12, node22).
func isInterpreter(n string) bool {
	return interpreters[n] || versionedInterp.MatchString(n)
}

func stripScriptExt(s string) string {
	for _, e := range []string{".js", ".mjs", ".cjs", ".ts", ".py", ".exe"} {
		s = strings.TrimSuffix(s, e)
	}
	return s
}

// procNames returns the names a process can be identified by.
func procNames(p platform.Process) []string {
	names := []string{strings.ToLower(stripScriptExt(p.Name))}
	if p.Exe != "" {
		names = append(names, strings.ToLower(stripScriptExt(fsview.Base(p.Exe))))
	}
	if len(p.Cmdline) > 0 {
		a0 := strings.ToLower(stripScriptExt(fsview.Base(p.Cmdline[0])))
		names = append(names, a0)
		if isInterpreter(a0) || isInterpreter(strings.ToLower(p.Name)) {
			for _, a := range p.Cmdline[1:] {
				if strings.HasPrefix(a, "-") {
					continue
				}
				names = append(names, strings.ToLower(stripScriptExt(fsview.Base(a))))
				break
			}
		}
	}
	return names
}

type nameSource struct {
	name   string
	script bool // the name of the script an interpreter runs
}

// procNameSources is procNames, telling script names apart.
func procNameSources(p platform.Process) []nameSource {
	out := []nameSource{{name: strings.ToLower(stripScriptExt(p.Name))}}
	if p.Exe != "" {
		out = append(out, nameSource{name: strings.ToLower(stripScriptExt(fsview.Base(p.Exe)))})
	}
	if len(p.Cmdline) > 0 {
		a0 := strings.ToLower(stripScriptExt(fsview.Base(p.Cmdline[0])))
		out = append(out, nameSource{name: a0})
		if isInterpreter(a0) || isInterpreter(strings.ToLower(p.Name)) {
			for _, a := range p.Cmdline[1:] {
				if strings.HasPrefix(a, "-") {
					continue
				}
				out = append(out, nameSource{name: strings.ToLower(stripScriptExt(fsview.Base(a))), script: true})
				break
			}
		}
	}
	return out
}

// procIsAgent checks a process that has an agent's name against that
// agent's identity rule: a different package, a launcher, or (for names
// other software also uses) no way to tell, means it is not the agent. A
// script run by an interpreter must come from the agent's package: a
// person's own claude.py is not Claude Code.
func procIsAgent(in *Input, name string, p platform.Process, script bool) bool {
	resolve := func(x string) string {
		if r, err := in.FS.EvalSymlinks(x); err == nil {
			return r
		}
		return x
	}
	if script {
		s := strings.ReplaceAll(scriptArg(p), "\\", "/")
		if !fsview.IsAbs(s) {
			return false
		}
		v := identify(in, name, s, resolve(s))
		if v.state == identNoRule {
			return inPackageDir(s)
		}
		return v.state == identConfirmed
	}
	path := strings.TrimSuffix(fsview.Clean(p.Exe), " (deleted)")
	if p.Exe == "" || isInterpreter(strings.ToLower(stripScriptExt(fsview.Base(path)))) {
		path = ""
		if s := strings.ReplaceAll(scriptArg(p), "\\", "/"); fsview.IsAbs(s) {
			path = s
		}
	}
	if path == "" {
		return identify(in, name, "", "").accepted()
	}
	return identify(in, name, path, resolve(path)).accepted()
}

// inPackageDir reports whether a script is part of an installed package.
func inPackageDir(s string) bool {
	l := strings.ToLower(s)
	for _, m := range []string{"/node_modules/", "/site-packages/", "/dist-packages/", "/pipx/venvs/", "/uv/tools/"} {
		if strings.Contains(l, m) {
			return true
		}
	}
	return false
}

type agentMatch struct {
	entityID string
	agentKey string // identity key, used to find its configured servers
	name     string
	pids     []int32
}

func (ProcessScanner) Scan(ctx context.Context, in *Input, prior *Result) (*Result, error) {
	b := newBuilder()
	if in.Procs == nil {
		b.cover(scannerProc, "processes", contracts.CoverageUnavailable, "no process lister for this platform")
		return b.result(), nil
	}
	snap, err := in.Procs.List(ctx)
	if err != nil {
		b.cover(scannerProc, "processes", contracts.CoverageUnavailable, "listing processes failed: "+err.Error())
		return b.result(), nil
	}
	procs := map[int32]*platform.Process{}
	children := map[int32][]int32{}
	var pids []int32
	for i := range snap.Processes {
		p := snap.Processes[i]
		p.Cmdline, _ = redact.Args(p.Cmdline) // defense in depth: listers already redact
		procs[p.PID] = &p
		pids = append(pids, p.PID)
		children[p.PPID] = append(children[p.PPID], p.PID)
	}
	sort.Slice(pids, func(i, j int) bool { return pids[i] < pids[j] })

	// executables known from earlier scanners, by path and resolved path
	exeByPath := map[string]*contracts.Entity{}
	launches := map[string]string{} // executable id -> agent id
	if prior != nil {
		for i := range prior.Entities {
			e := &prior.Entities[i]
			if e.Kind == contracts.KindExecutable {
				exeByPath[e.Path] = e
				if e.Attributes.ResolvedPath != "" {
					exeByPath[e.Attributes.ResolvedPath] = e
				}
			}
		}
		for _, ed := range prior.Edges {
			if ed.Relation == contracts.RelLaunches {
				launches[ed.From] = ed.To
			}
		}
	}

	entries := append(append([]registry.Entry{}, in.Registry.Entries...), ManualRegistryEntries(in.Manual)...)
	entries = append(entries, toolAgentEntries(in.Registry)...)
	runtimeOfPID := map[int32]string{} // pid -> local model runtime name
	matches := map[string]*agentMatch{}
	agentOfPID := map[int32]string{}
	nReg, nManual := len(in.Registry.Entries), len(ManualRegistryEntries(in.Manual))
	var skippedProcs []string // processes with an agent's name that are not that agent
	for _, pid := range pids {
		p := procs[pid]
		names := procNameSources(*p)
		hit, app := macAppOf(in, entries, p.Exe)
		for i := range entries {
			if hit != nil {
				break
			}
			e := &entries[i]
			manual := i >= nReg && i < nReg+nManual
			cands := append(append([]string{}, e.ProcessNames...), e.Binaries...)
			for _, c := range cands {
				for _, n := range names {
					if !strings.EqualFold(c, n.name) {
						continue
					}
					if !manual && !n.script && isOtherMacApp(in, p.Exe, c) {
						skippedProcs = append(skippedProcs, fmt.Sprintf("desktop application %q (pid %d) is not counted as the %s program", p.Exe, pid, c))
						continue
					}
					if manual || procIsAgent(in, c, *p, n.script) {
						hit = e
					} else {
						skippedProcs = append(skippedProcs, fmt.Sprintf("running process %q (pid %d) is not counted as %s", firstOr(p.Cmdline, p.Name), pid, c))
					}
				}
			}
		}
		// exe path that a known executable resolves to
		if exe, ok := exeByPath[fsview.Clean(p.Exe)]; ok && p.Exe != "" {
			if hit == nil {
				if aid, ok := launches[exe.ID]; ok {
					for i := range entries {
						if AgentEntityID(entries[i]) == aid {
							hit = &entries[i]
						}
					}
				}
			}
			x := contracts.NewEntity(contracts.KindExecutable, exe.IdentityKey, exe.Name)
			x.Status = contracts.StatusRunning
			x.Attributes.PIDs = []int32{pid}
			x.Evidence = []contracts.Evidence{pev(scannerProc, "process running from this executable", contracts.BasisObserved, pid)}
			b.entity(x)
		}
		if hit == nil {
			continue
		}
		id := AgentEntityID(*hit)
		if exePath := strings.TrimSuffix(fsview.Clean(p.Exe), " (deleted)"); app == "" && p.Exe != "" && exeByPath[exePath] == nil && fsview.IsAbs(exePath) && !isInterpreter(strings.ToLower(stripScriptExt(fsview.Base(exePath)))) {
			// the agent runs a binary that is not the one on the search path
			// (e.g. an older version still running after an auto-update)
			var problems []string
			exeName := p.Name
			if len(hit.Binaries) > 0 {
				exeName = hit.Binaries[0]
			}
			x := executableEntity(in, exeName, "agent", exePath, exePath, "executable of a running agent process (not the binary on the search path)", &problems)
			x.Status = contracts.StatusRunning
			x.Attributes.PIDs = []int32{pid}
			x.Evidence = append(x.Evidence, pev(scannerProc, "process running from this executable", contracts.BasisObserved, pid))
			if strings.HasSuffix(p.Exe, " (deleted)") {
				x.Evidence = append(x.Evidence, pev(scannerProc, "executable file was deleted or replaced after the process started", contracts.BasisObserved, pid))
			}
			b.entity(x)
			b.edge(x.ID, contracts.RelLaunches, id, contracts.EdgeObserved, pev(scannerProc, "agent process runs this executable", contracts.BasisObserved, pid))
			ag := agentEntity(*hit)
			fact := "running process executable " + exePath + " differs from the one on the search path"
			if x.Version != "" {
				fact += " (running version " + x.Version + ")"
			}
			ag.Evidence = []contracts.Evidence{pev(scannerProc, fact, contracts.BasisObserved, pid)}
			if in.OS == platform.Darwin && strings.Contains(exePath, macAppMain) {
				// a copy that an application brings along (Claude Desktop has its
				// own Claude Code) can be the only one; an installed program
				// found by an earlier scanner keeps its path and version
				ag.Path, ag.Version = exePath, x.Version
			}
			b.entity(ag)
		}
		m := matches[id]
		if m == nil {
			key := hit.ID
			if hit.IdentityKey != "" {
				key = hit.IdentityKey
			}
			m = &agentMatch{entityID: id, agentKey: key, name: hit.Name}
			matches[id] = m
		}
		m.pids = append(m.pids, pid)
		agentOfPID[pid] = id
		if hit.Kind == "integration" {
			runtimeOfPID[pid] = hit.Name
		}
		ent := agentEntity(*hit)
		ent.Status = contracts.StatusRunning
		ent.Attributes.PIDs = []int32{pid}
		ent.Evidence = []contracts.Evidence{pev(scannerProc, "process running", contracts.BasisObserved, pid)}
		if app != "" {
			ent.Path = app
			ent.Evidence = append(ent.Evidence, pev(scannerProc, "main program of the application "+app, contracts.BasisObserved, pid))
		}
		b.entity(ent)
	}

	// configured MCP servers by agent
	byAgent := map[string][]*contracts.Entity{}
	var httpServers []*contracts.Entity
	if prior != nil {
		for i := range prior.Entities {
			e := &prior.Entities[i]
			if e.Kind != contracts.KindMCPServer {
				continue
			}
			if parts := strings.SplitN(e.IdentityKey, "|", 3); len(parts) == 3 && parts[0] == "mcp" {
				byAgent[parts[1]] = append(byAgent[parts[1]], e)
			}
			if e.Attributes.URL != "" {
				httpServers = append(httpServers, e)
			}
		}
	}

	markRunningExtensions(b, in, prior, procs, children, matches)
	inferAgents(b, snap, procs, pids, matches, agentOfPID, runtimeOfPID)
	if len(skippedProcs) > 0 {
		b.cover(scannerProc, "agent-name-processes", contracts.CoveragePartial,
			"a different program, a launcher, or one that could not be confirmed; the behaviour rules (starting MCP servers, frameworks, local models) still apply to them: "+
				capList(skippedProcs, 20))
	}

	// descendants of agent processes
	ids := make([]string, 0, len(matches))
	for id := range matches {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		m := matches[id]
		for _, root := range m.pids {
			queue := []struct {
				pid   int32
				depth int
			}{{root, 0}}
			for len(queue) > 0 {
				cur := queue[0]
				queue = queue[1:]
				for _, c := range children[cur.pid] {
					if _, isAgent := agentOfPID[c]; isAgent || cur.depth >= 5 {
						continue
					}
					queue = append(queue, struct {
						pid   int32
						depth int
					}{c, cur.depth + 1})
					p := procs[c]
					matched := false
					for _, s := range byAgent[m.agentKey] {
						if s.Attributes.Transport != "stdio" || !stdioMatches(s, *p) {
							continue
						}
						matched = true
						up := contracts.NewEntity(contracts.KindMCPServer, s.IdentityKey, s.Name)
						up.Status = contracts.StatusRunning
						up.Attributes.PIDs = []int32{c}
						up.Evidence = []contracts.Evidence{pev(scannerProc, fmt.Sprintf("running as a descendant of %s (pid %d)", m.name, root), contracts.BasisObserved, c)}
						b.entity(up)
						b.edge(id, contracts.RelLaunches, s.ID, contracts.EdgeObserved, pev(scannerProc, "server process is a descendant of the agent process", contracts.BasisObserved, c))
					}
					if !matched && !startsMCPChild(c, children, procs) {
						if name := mcpProcessName(*p); name != "" {
							key := "proc|" + m.agentKey + "|" + name
							o := contracts.NewEntity(contracts.KindMCPServer, key, name)
							o.Status = contracts.StatusRunning
							o.Attributes.Transport = "stdio"
							o.Attributes.Command = firstOr(p.Cmdline, p.Name)
							if len(p.Cmdline) > 1 {
								o.Attributes.Args = p.Cmdline[1:]
							}
							o.Attributes.PIDs = []int32{c}
							o.Evidence = []contracts.Evidence{
								pev(scannerProc, "MCP-like process running under "+m.name+" with no matching config entry", contracts.BasisObserved, c),
								pev(scannerProc, "identified as an MCP server from its command line", contracts.BasisInferred, c),
							}
							if l := AnalyzeLauncher(o.Attributes.Command, o.Attributes.Args); l != nil {
								o.Attributes.Launcher, o.Attributes.Unpinned = l, !l.Pinned
							}
							b.entity(o)
							b.edge(id, contracts.RelLaunches, o.ID, contracts.EdgeObserved, pev(scannerProc, "server process is a descendant of the agent process", contracts.BasisObserved, c))
						}
					}
				}
			}
		}
	}

	// localhost listeners: HTTP/SSE MCP servers and agent connections
	listenPort := map[int][]int32{}
	for _, l := range snap.Listeners {
		if isLocalAddr(l.Addr) {
			listenPort[l.Port] = append(listenPort[l.Port], l.PID)
		}
	}
	connsByPort := map[int][]int32{}
	for _, c := range snap.Conns {
		connsByPort[c.RemotePort] = append(connsByPort[c.RemotePort], c.PID)
	}
	matchedListener := map[int32]bool{}
	for _, s := range httpServers {
		host, port := urlHostPort(s.Attributes.URL)
		if port == 0 || !isLocalHost(host) {
			continue
		}
		lp := listenPort[port]
		if len(lp) == 0 {
			continue
		}
		up := contracts.NewEntity(contracts.KindMCPServer, s.IdentityKey, s.Name)
		up.Status = contracts.StatusRunning
		up.Attributes.Ports = []int{port}
		up.Attributes.PIDs = lp
		for _, pid := range lp {
			matchedListener[pid] = true
			up.Evidence = append(up.Evidence, pev(scannerProc, fmt.Sprintf("a process is listening on localhost:%d, the port in this server's URL", port), contracts.BasisObserved, pid))
		}
		b.entity(up)
		for _, cpid := range connsByPort[port] {
			if aid := ancestorAgent(cpid, procs, agentOfPID); aid != "" {
				b.edge(aid, contracts.RelConnectsTo, s.ID, contracts.EdgeObserved, pev(scannerProc, fmt.Sprintf("agent process has an established connection to localhost:%d", port), contracts.BasisObserved, cpid))
			}
		}
	}
	// agent-owned listeners (e.g. ollama serve) and unknown MCP-looking listeners
	for port, lp := range listenPort {
		for _, pid := range lp {
			if aid, ok := agentOfPID[pid]; ok {
				e := b.get(aid)
				if e != nil {
					e.Attributes.Ports = append(e.Attributes.Ports, port)
					e.Evidence = append(e.Evidence, pev(scannerProc, fmt.Sprintf("listening on localhost:%d", port), contracts.BasisObserved, pid))
				}
				continue
			}
			if matchedListener[pid] {
				continue
			}
			p := procs[pid]
			if p == nil {
				continue
			}
			if name := mcpProcessName(*p); name != "" {
				o := contracts.NewEntity(contracts.KindMCPServer, "listen|"+name+"|"+strconv.Itoa(port), name)
				o.Status = contracts.StatusRunning
				o.Attributes.Transport = "http"
				o.Attributes.Ports = []int{port}
				o.Attributes.PIDs = []int32{pid}
				o.Attributes.Command = firstOr(p.Cmdline, p.Name)
				o.Evidence = []contracts.Evidence{
					pev(scannerProc, fmt.Sprintf("MCP-like process listening on localhost:%d with no matching config entry", port), contracts.BasisObserved, pid),
				}
				b.entity(o)
			}
		}
	}

	if len(snap.Gaps) > 0 {
		b.cover(scannerProc, "processes", contracts.CoveragePartial, strings.Join(snap.Gaps, "; "))
	} else {
		b.cover(scannerProc, "processes", contracts.CoverageComplete, fmt.Sprintf("%d processes inspected", len(snap.Processes)))
	}
	b.cover(scannerProc, "unrecognized-agents", contracts.CoveragePartial, "agents without a registry entry are identified only by behaviour visible in the process table: starting an MCP server, running a known agent framework, or connecting to a local model runtime; a custom program that calls a remote model API directly is not identified")
	b.cover(scannerProc, "editor-extensions", contracts.CoveragePartial, "an editor extension is marked running only when it has a process of its own (e.g. Copilot's copilot-runtime); extensions that run entirely inside the editor's shared extension host stay 'present' even while in use")
	b.cover(scannerProc, "process-environment", contracts.CoverageUnavailable, "process environments are never read (they hold secrets); credentials passed to running agents via env are not visible")
	b.cover(scannerProc, "remote-mcp-traffic", contracts.CoverageUnavailable, "which agent talks to which remote (non-localhost) MCP server or model API is not tracked yet; that needs the planned network proxy")
	return b.result(), nil
}

// startsMCPChild reports a launcher (npx, uvx, docker run) whose MCP server
// runs as its own child process: the child is the server, not the launcher.
func startsMCPChild(pid int32, children map[int32][]int32, procs map[int32]*platform.Process) bool {
	found := false
	walkDescendants(pid, children, 3, func(c int32) {
		if p := procs[c]; p != nil && !found && looksLikeMCP(*p) {
			found = true
		}
	})
	return found
}

func firstOr(s []string, d string) string {
	if len(s) > 0 {
		return s[0]
	}
	return d
}

func ancestorAgent(pid int32, procs map[int32]*platform.Process, agentOf map[int32]string) string {
	for i := 0; i < 10 && pid > 0; i++ {
		if a, ok := agentOf[pid]; ok {
			return a
		}
		p := procs[pid]
		if p == nil {
			return ""
		}
		pid = p.PPID
	}
	return ""
}

// stdioMatches decides whether a process is the configured stdio server.
func stdioMatches(s *contracts.Entity, p platform.Process) bool {
	argv := append([]string{p.Name}, p.Cmdline...)
	has := func(tok string) bool {
		if tok == "" || strings.Contains(tok, redact.Marker) {
			return false
		}
		for _, a := range argv {
			if a == tok || strings.HasSuffix(a, "/"+tok) || (len(tok) >= 6 && strings.Contains(a, tok)) {
				return true
			}
		}
		return false
	}
	a := s.Attributes
	if a.Launcher != nil && a.Launcher.Package != "" {
		pkg := a.Launcher.Package
		if has(pkg) {
			return true
		}
		if i := strings.LastIndex(pkg, "/"); i >= 0 && has(pkg[i+1:]) {
			return true
		}
		return false
	}
	cmd := strings.ToLower(stripScriptExt(fsview.Base(a.Command)))
	nameOK := false
	for _, n := range procNames(p) {
		if n == cmd {
			nameOK = true
		}
	}
	if !nameOK && !has(a.Command) {
		return false
	}
	for _, x := range a.Args {
		if strings.HasPrefix(x, "-") || strings.Contains(x, redact.Marker) {
			continue
		}
		return has(x)
	}
	return true
}

// mcpProcessName returns a short server name if what the process runs (its
// program, or the script, module, package or image an interpreter, package
// runner or container CLI starts) is named like an MCP server, else "".
// Other arguments do not count: "vim mcp-notes.txt" is not an MCP server.
func mcpProcessName(p platform.Process) string {
	for _, t := range runTargets(p) {
		if n := mcpTargetName(t); n != "" {
			return n
		}
	}
	return ""
}

func urlHostPort(raw string) (string, int) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", 0
	}
	port, _ := strconv.Atoi(u.Port())
	if port == 0 {
		switch u.Scheme {
		case "http", "ws":
			port = 80
		case "https", "wss":
			port = 443
		}
	}
	return u.Hostname(), port
}

func isLocalHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

func isLocalAddr(a string) bool { return a == "" || a == "*" || isLocalHost(a) }
