package discovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strings"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/discovery/registry"
	"github.com/alvinneal/Thrianta/internal/fsview"
)

const factConfigDirPresent = "config directory present"

const (
	scannerConfig  = "config"
	maxConfigBytes = 16 << 20
)

// ConfigScanner reads the config locations listed in the registry (and in
// manual entries) and turns MCP server definitions, hooks and credential
// files into entities and configured edges.
type ConfigScanner struct{}

func (ConfigScanner) Name() string { return scannerConfig }

// AgentEntityID returns the entity id of a registry or manual entry.
func AgentEntityID(e registry.Entry) string {
	k, key := agentKind(e), e.ID
	if e.IdentityKey != "" {
		key = e.IdentityKey
	}
	return contracts.EntityID(k, key)
}

func agentKind(e registry.Entry) contracts.Kind {
	if e.EntityKind != "" {
		return contracts.Kind(e.EntityKind)
	}
	if e.Kind == "integration" {
		return contracts.KindIntegration
	}
	return contracts.KindAgent
}

func agentEntity(e registry.Entry) contracts.Entity {
	key := e.ID
	if e.IdentityKey != "" {
		key = e.IdentityKey
	}
	ent := contracts.NewEntity(agentKind(e), key, e.Name)
	ent.Attributes.RegistryID = e.ID
	if e.Role == "editor" {
		ent.Attributes.Category = "editor"
	}
	if e.Manual {
		ent.Attributes.RegistryID = ""
	} else {
		ent.Attributes.SupportsHooks = e.SupportsHooks
		ent.Attributes.HookMechanism = e.HookMechanism
		ent.Attributes.RegistryVerified = e.Verified
	}
	return ent
}

// ManualRegistryEntries turns manual entries that declare config paths into
// registry-like entries so their MCP configs get parsed too.
func ManualRegistryEntries(ms []contracts.ManualEntry) []registry.Entry {
	var out []registry.Entry
	for _, m := range ms {
		if len(m.ConfigPaths) == 0 && m.Executable == "" {
			continue
		}
		f := m.MCPFormat
		if f == "" {
			f = "mcp_json"
		}
		e := registry.Entry{ID: m.IdentityKey, Name: m.Name, Kind: "agent", Manual: true, EntityKind: string(m.Kind), IdentityKey: m.IdentityKey,
			SupportsHooks: "unknown", Verified: contracts.BoolPtr(false), Source: "manual entry"}
		if m.Executable != "" {
			e.Binaries = []string{fsview.Base(m.Executable)}
		}
		if len(m.ConfigPaths) > 0 {
			e.Configs = []registry.Config{{Role: "mcp", Format: f, Scope: "user", Paths: registry.PerOS{"all": m.ConfigPaths},
				Verified: contracts.BoolPtr(true), Source: "declared in manual entry"}}
		}
		out = append(out, e)
	}
	return out
}

type entryState struct {
	entry      registry.Entry
	found      bool
	evidence   []contracts.Evidence
	problems   []string
	checked    int
	unverified int
	hookEvents []string
}

type configRun struct {
	in       *Input
	b        *builder
	states   []*entryState
	projects map[string]bool
}

func (ConfigScanner) Scan(ctx context.Context, in *Input, _ *Result) (*Result, error) {
	run := &configRun{in: in, b: newBuilder(), projects: map[string]bool{}}
	for _, p := range in.Projects {
		run.projects[fsview.Clean(p)] = true
	}
	entries := append(append([]registry.Entry{}, in.Registry.Entries...), ManualRegistryEntries(in.Manual)...)
	for _, e := range entries {
		run.states = append(run.states, &entryState{entry: e})
	}
	// pass 1: user, managed and system scope (also learns project paths)
	for _, st := range run.states {
		for _, c := range st.entry.Configs {
			if c.Scope == "project" {
				continue
			}
			for _, t := range c.Paths.For(in.OS) {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				st.checked++
				if !c.IsVerified(st.entry) {
					st.unverified++
				}
				p, ok := in.Paths.Expand(t)
				if !ok {
					continue
				}
				run.handle(st, c, p, "")
			}
		}
	}
	// pass 2: project scope for every known project
	projects := make([]string, 0, len(run.projects))
	for p := range run.projects {
		projects = append(projects, p)
	}
	sort.Strings(projects)
	for _, st := range run.states {
		for _, c := range st.entry.Configs {
			if c.Scope != "project" {
				continue
			}
			for _, t := range c.Paths.For(in.OS) {
				st.checked++
				if !c.IsVerified(st.entry) {
					st.unverified++
				}
				for _, proj := range projects {
					run.handle(st, c, fsview.Join(proj, strings.TrimPrefix(t, "{project}/")), proj)
				}
			}
		}
	}
	// agent entities and coverage
	for _, st := range run.states {
		e := st.entry
		scope := "agent:" + e.ID
		if st.found {
			ent := agentEntity(e)
			ent.Evidence = st.evidence
			ent.Attributes.HookEvents = st.hookEvents
			run.b.entity(ent)
		}
		switch {
		case st.checked == 0 && !e.Manual: // no known location, so nothing was inspected
		case len(st.problems) > 0:
			run.b.cover(scannerConfig, scope, contracts.CoveragePartial, strings.Join(st.problems, "; "))
		case st.unverified > 0 && !e.Manual:
			state := "config found and read"
			if !st.found {
				state = "no config found at any known location"
			}
			run.b.cover(scannerConfig, scope, contracts.CoveragePartial,
				fmt.Sprintf("%s; %d of %d config locations are not confirmed in vendor docs, so a config kept elsewhere could be missed", state, st.unverified, st.checked))
		case !st.found:
			run.b.cover(scannerConfig, scope, contracts.CoverageComplete, "no config found at any known location")
		default:
			run.b.cover(scannerConfig, scope, contracts.CoverageComplete, "config found and read")
		}
		for _, n := range e.CoverageNotes {
			if len(n.OS) > 0 && !contains(n.OS, in.OS) {
				continue
			}
			run.b.cover(scannerConfig, n.Scope, contracts.CoverageStatus(n.Status), n.Reason)
		}
	}
	run.b.cover(scannerConfig, "projects", contracts.CoveragePartial,
		fmt.Sprintf("project configs (.mcp.json, .vscode/mcp.json, ...) were read in %d project folder(s) known from agent state or --project; other projects are not visible", len(projects)))
	run.b.cover(scannerConfig, "mcp-tools", contracts.CoverageUnavailable,
		"the tools each MCP server exposes are not enumerated: that requires starting the server, which discovery never does")
	return run.b.result(), nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func describeErr(err error) string {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	case errors.Is(err, fsview.ErrTooLarge):
		return fmt.Sprintf("larger than %d MiB, skipped", maxConfigBytes>>20)
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

func (r *configRun) problem(st *entryState, path string, err error) {
	st.problems = append(st.problems, fmt.Sprintf("%s: %s", path, describeErr(err)))
}

// statKnown stats p and records non-"not exist" failures as problems.
func (r *configRun) stat(st *entryState, p string) (fs.FileInfo, bool) {
	info, err := r.in.FS.Stat(p)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) && !isNotDir(err) {
			r.problem(st, p, err)
		}
		return nil, false
	}
	return info, true
}

func isNotDir(err error) bool { return strings.Contains(err.Error(), "not a directory") }

func (r *configRun) handle(st *entryState, c registry.Config, p, project string) {
	info, ok := r.stat(st, p)
	if !ok {
		return
	}
	e := st.entry
	switch c.Role {
	case "presence":
		st.found = true
		st.evidence = append(st.evidence, ev(scannerConfig, factConfigDirPresent, contracts.BasisObserved, p, ""))
		return
	case "models":
		if !info.IsDir() {
			return
		}
		st.found = true
		models, err := listOllamaModels(r.in.FS, p)
		if err != nil {
			r.problem(st, p, err)
		}
		st.evidence = append(st.evidence, ev(scannerConfig, fmt.Sprintf("models directory present (%d models)", len(models)), contracts.BasisObserved, p, ""))
		ent := agentEntity(e)
		ent.Attributes.ModelsDir = p
		ent.Attributes.Models = models
		r.b.entity(ent)
		return
	}
	if info.IsDir() {
		if c.Role != "hooks" {
			return
		}
		ents, err := r.in.FS.ReadDir(p)
		if err != nil {
			r.problem(st, p, err)
			return
		}
		for _, de := range ents {
			if !de.IsDir() && strings.HasSuffix(strings.ToLower(de.Name()), ".json") {
				r.file(st, c, fsview.Join(p, de.Name()), project)
			}
		}
		return
	}
	r.file(st, c, p, project)
}

func (r *configRun) file(st *entryState, c registry.Config, p, project string) {
	e := st.entry
	data, err := fsview.ReadFile(r.in.FS, p, maxConfigBytes)
	if err != nil {
		r.problem(st, p, err)
		return
	}
	st.found = true
	agentID := AgentEntityID(e)
	verified := c.IsVerified(e)

	if c.Role == "credentials" {
		pc, err := parseConfig(data, c.Format, c.Role)
		cred := contracts.NewEntity(contracts.KindCredentialRef, "file:"+p, fsview.Base(p))
		cred.Path = p
		cred.Attributes.CredentialSource = "file"
		cred.Attributes.RegistryID = e.ID
		cred.Attributes.RegistryVerified = contracts.BoolPtr(verified)
		cred.Evidence = []contracts.Evidence{ev(scannerConfig, "credential file present (values not read)", contracts.BasisObserved, p, "")}
		if err != nil {
			r.problem(st, p, err)
		} else {
			cred.Attributes.KeyPaths = pc.KeyPaths
			cred.Attributes.ValuePresent = contracts.BoolPtr(pc.AnyValue)
		}
		r.b.entity(cred)
		st.evidence = append(st.evidence, ev(scannerConfig, "credential file present", contracts.BasisObserved, p, ""))
		r.b.edge(agentID, contracts.RelUses, cred.ID, contracts.EdgeConfigured, ev(scannerConfig, "agent's credential store location", contracts.BasisInferred, p, ""))
		return
	}

	sum := sha256.Sum256(data)
	src := contracts.NewEntity(contracts.KindConfigSource, p, fsview.Base(p))
	src.Path = p
	src.SHA256 = hex.EncodeToString(sum[:])
	src.Attributes = contracts.Attributes{RegistryID: e.ID, ConfigFormat: c.Format, ConfigRole: c.Role, Scope: c.Scope, ProjectPath: project,
		Volatile: c.Volatile, RegistryVerified: contracts.BoolPtr(verified)}
	if e.Manual {
		src.Attributes.RegistryID = ""
	}
	src.Evidence = []contracts.Evidence{ev(scannerConfig, "config file present", contracts.BasisObserved, p, "")}
	st.evidence = append(st.evidence, ev(scannerConfig, "config file present", contracts.BasisObserved, p, ""))
	r.b.edge(src.ID, contracts.RelConfigures, agentID, contracts.EdgeConfigured, ev(scannerConfig, "config file read by agent", contracts.BasisDeclared, p, ""))

	pc, err := parseConfig(data, c.Format, c.Role)
	if err != nil {
		r.problem(st, p, err)
		src.Evidence = append(src.Evidence, ev(scannerConfig, "parse failed: "+err.Error(), contracts.BasisObserved, p, ""))
		r.b.entity(src)
		return
	}
	r.b.entity(src)
	for _, proj := range pc.Projects {
		if fsview.IsAbs(proj) {
			r.projects[fsview.Clean(proj)] = true
		}
	}
	if len(pc.HookEvents) > 0 {
		st.hookEvents = append(st.hookEvents, pc.HookEvents...)
		st.evidence = append(st.evidence, ev(scannerConfig, "hooks configured: "+strings.Join(pc.HookEvents, ", "), contracts.BasisDeclared, p, "hooks"))
	}
	for _, s := range pc.Servers {
		r.server(st, c, p, project, src.ID, agentID, s)
	}
	for _, f := range pc.Secrets {
		cred := contracts.NewEntity(contracts.KindCredentialRef, "cfg|"+p+"|"+f.KeyPath+"|"+f.Name, f.Name)
		cred.Path = p
		cred.Attributes.CredentialSource = f.Source
		cred.Attributes.ValuePresent = contracts.BoolPtr(f.Present)
		cred.Attributes.ValueRef = f.Ref
		cred.Attributes.KeyPaths = []string{f.KeyPath}
		cred.Evidence = []contracts.Evidence{ev(scannerConfig, "credential-named key in agent config (value not stored)", contracts.BasisDeclared, p, f.KeyPath)}
		r.b.entity(cred)
		r.b.edge(agentID, contracts.RelUses, cred.ID, contracts.EdgeConfigured, ev(scannerConfig, "agent config carries this credential", contracts.BasisDeclared, p, f.KeyPath))
	}
}

// ServerKey is the identity key of a configured MCP server.
func ServerKey(agentKey, scope, file, keyPath string) string {
	return "mcp|" + agentKey + "|" + scope + "|" + file + "|" + keyPath
}

func (r *configRun) server(st *entryState, c registry.Config, file, project, srcID, agentID string, s ParsedServer) {
	e := st.entry
	scope := c.Scope
	if s.Scope != "" {
		scope = s.Scope
	}
	if s.ProjectPath != "" {
		project = s.ProjectPath
	}
	agentKey := e.ID
	if e.IdentityKey != "" {
		agentKey = e.IdentityKey
	}
	ent := contracts.NewEntity(contracts.KindMCPServer, ServerKey(agentKey, scope, file, s.KeyPath), s.Name)
	a := &ent.Attributes
	a.RegistryID = e.ID
	if e.Manual {
		a.RegistryID = ""
	}
	a.Scope, a.ProjectPath = scope, project
	a.Transport, a.Command, a.Args, a.URL, a.Cwd = s.Transport, s.Command, s.Args, s.URL, s.Cwd
	for _, k := range s.Env {
		a.EnvKeys = append(a.EnvKeys, k.Name)
	}
	for _, k := range s.Headers {
		a.HeaderKeys = append(a.HeaderKeys, k.Name)
	}
	if s.Disabled {
		ent.Status = contracts.StatusDisabled
	}
	ent.Evidence = []contracts.Evidence{ev(scannerConfig, "MCP server defined in config", contracts.BasisDeclared, file, s.KeyPath)}
	if s.Transport != "" {
		basis, fact := contracts.BasisDeclared, "transport "+s.Transport
		if !s.TransportDeclared {
			basis, fact = contracts.BasisInferred, "transport "+s.Transport+" inferred from fields present"
		}
		ent.Evidence = append(ent.Evidence, ev(scannerConfig, fact, basis, file, s.KeyPath))
	}
	if l := AnalyzeLauncher(s.Command, s.Args); l != nil {
		a.Launcher = l
		a.Unpinned = !l.Pinned
		fact := fmt.Sprintf("launched via %s, package %s, pin %s", l.Kind, l.Package, l.PinKind)
		ent.Evidence = append(ent.Evidence, ev(scannerConfig, fact, contracts.BasisInferred, file, s.KeyPath+".args"))
	}
	r.b.entity(ent)
	r.b.edge(srcID, contracts.RelConfigures, ent.ID, contracts.EdgeConfigured, ev(scannerConfig, "server defined here", contracts.BasisDeclared, file, s.KeyPath))
	rel := contracts.RelLaunches
	if s.Transport != "stdio" && s.Transport != "" {
		rel = contracts.RelConnectsTo
	}
	r.b.edge(agentID, rel, ent.ID, contracts.EdgeConfigured, ev(scannerConfig, "agent config declares this server", contracts.BasisDeclared, file, s.KeyPath))

	for _, cf := range s.Creds {
		cred := contracts.NewEntity(contracts.KindCredentialRef, "cfg|"+file+"|"+cf.KeyPath+"|"+cf.Name, cf.Name)
		cred.Path = file
		cred.Attributes.CredentialSource = cf.Source
		cred.Attributes.ValuePresent = contracts.BoolPtr(cf.Present)
		cred.Attributes.ValueRef = cf.Ref
		cred.Attributes.KeyPaths = []string{cf.KeyPath}
		cred.Evidence = []contracts.Evidence{ev(scannerConfig, "credential referenced by MCP server config (value not stored)", contracts.BasisDeclared, file, cf.KeyPath)}
		r.b.entity(cred)
		r.b.edge(ent.ID, contracts.RelUses, cred.ID, contracts.EdgeConfigured, ev(scannerConfig, "server config carries this credential", contracts.BasisDeclared, file, cf.KeyPath))
	}
	for _, v := range sortedUnique(s.EnvVarRefs) {
		cred := EnvCredential(r.in, v)
		cred.Evidence = append(cred.Evidence, ev(scannerConfig, "environment variable referenced by MCP server config", contracts.BasisDeclared, file, s.KeyPath))
		r.b.entity(cred)
		r.b.edge(ent.ID, contracts.RelUses, cred.ID, contracts.EdgeConfigured, ev(scannerConfig, "server reads this environment variable", contracts.BasisDeclared, file, s.KeyPath))
	}
}

// EnvCredential builds the credential_ref for an environment variable name.
// value_present reflects the scanning environment only.
func EnvCredential(in *Input, name string) contracts.Entity {
	cred := contracts.NewEntity(contracts.KindCredentialRef, "env:"+name, name)
	cred.Attributes.CredentialSource = "env"
	cred.Attributes.ValuePresent = contracts.BoolPtr(in.Paths.Getenv(name) != "")
	return cred
}

// listOllamaModels lists "name:tag" from models/manifests/<host>/<ns>/<name>/<tag>.
func listOllamaModels(f fsview.FS, dir string) ([]string, error) {
	var out []string
	root := fsview.Join(dir, "manifests")
	hosts, err := f.ReadDir(root)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	for _, h := range hosts {
		if !h.IsDir() {
			continue
		}
		nss, _ := f.ReadDir(fsview.Join(root, h.Name()))
		for _, ns := range nss {
			names, _ := f.ReadDir(fsview.Join(root, h.Name(), ns.Name()))
			for _, n := range names {
				tags, _ := f.ReadDir(fsview.Join(root, h.Name(), ns.Name(), n.Name()))
				for _, t := range tags {
					model := n.Name()
					if ns.Name() != "library" {
						model = ns.Name() + "/" + model
					}
					out = append(out, model+":"+t.Name())
					if len(out) >= 500 {
						return out, nil
					}
				}
			}
		}
	}
	return out, nil
}

var _ = io.EOF
