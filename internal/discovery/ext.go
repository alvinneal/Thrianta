package discovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/fsview"
	"github.com/alvinneal/Thrianta/internal/redact"
)

const (
	scannerExt      = "extension"
	maxManifestSize = 16 << 20
)

// AI-related contribution points in a VS Code extension manifest.
var aiContributions = []string{"mcpServerDefinitionProviders", "chatParticipants", "languageModelTools", "languageModelChatProviders", "chatSessions", "chatAgents"}

// agentContributions make an extension an agent itself (it talks to the
// user or drives a model). An extension with only languageModelTools or
// mcpServerDefinitionProviders gives tools to agents but is not one.
var agentContributions = map[string]bool{"chatParticipants": true, "languageModelChatProviders": true, "chatSessions": true, "chatAgents": true}

// Extension roles, stored in Attributes.Category.
const (
	ExtRoleAgent = "ai_agent"
	ExtRoleTools = "ai_tools"
)

// ExtensionScanner reads VS Code / Cursor extension manifests and reports
// extensions that embed an agent or expose MCP servers.
type ExtensionScanner struct{}

func (ExtensionScanner) Name() string { return scannerExt }

type manifest struct {
	Name        string                     `json:"name"`
	Publisher   string                     `json:"publisher"`
	Version     string                     `json:"version"`
	DisplayName string                     `json:"displayName"`
	Contributes map[string]json.RawMessage `json:"contributes"`
}

func (ExtensionScanner) Scan(ctx context.Context, in *Input, _ *Result) (*Result, error) {
	b := newBuilder()
	if in.Exts == nil {
		b.cover(scannerExt, "editors", contracts.CoverageUnavailable, "no extension locator for this platform")
		return b.result(), nil
	}
	for _, d := range in.Exts.Dirs(in.Paths) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		scope := "extensions:" + d.Path
		ents, err := in.FS.ReadDir(d.Path)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) && !isNotDir(err) {
				b.cover(scannerExt, scope, contracts.CoveragePartial, describeErr(err))
			}
			continue
		}
		hostID := ""
		if e, ok := in.Registry.ByID(d.Product); ok {
			host := agentEntity(e)
			hostID = host.ID
			if !d.Builtin {
				host.Evidence = []contracts.Evidence{ev(scannerExt, "user extensions directory present", contracts.BasisObserved, d.Path, "")}
			} else {
				host.Evidence = []contracts.Evidence{ev(scannerExt, "application extensions directory present", contracts.BasisObserved, d.Path, "")}
			}
			b.entity(host)
		}
		obsolete := readObsolete(in.FS, d.Path)
		var problems []string
		total, ai := 0, 0
		for _, de := range ents {
			if !de.IsDir() || strings.HasPrefix(de.Name(), ".") || obsolete[de.Name()] {
				continue
			}
			total++
			dir := fsview.Join(d.Path, de.Name())
			mp := fsview.Join(dir, "package.json")
			data, err := fsview.ReadFile(in.FS, mp, maxManifestSize)
			if err != nil {
				if !errors.Is(err, fs.ErrNotExist) {
					problems = append(problems, de.Name()+": "+describeErr(err))
				}
				continue
			}
			var m manifest
			if err := json.Unmarshal(data, &m); err != nil {
				problems = append(problems, de.Name()+": package.json: "+sanitizeErr(err).Error())
				continue
			}
			if m.Publisher == "" || m.Name == "" {
				continue
			}
			id := strings.ToLower(m.Publisher + "." + m.Name)
			known, isKnown := in.Registry.ExtensionByID(id)
			var contrib []string
			for _, k := range aiContributions {
				if raw, ok := m.Contributes[k]; ok && string(raw) != "[]" && string(raw) != "null" {
					contrib = append(contrib, k)
				}
			}
			if !isKnown && len(contrib) == 0 {
				continue
			}
			ai++
			name := m.DisplayName
			if isKnown && known.Name != "" {
				name = known.Name
			}
			if name == "" || strings.HasPrefix(name, "%") {
				name = id
			}
			sum := sha256.Sum256(data)
			ext := contracts.NewEntity(contracts.KindExtension, "ext|"+dir, name)
			ext.Path = dir
			ext.Version = redact.Value(m.Version)
			ext.SHA256 = hex.EncodeToString(sum[:])
			ext.Attributes.Publisher = m.Publisher
			ext.Attributes.Contributes = contrib
			if isKnown {
				ext.Attributes.RegistryID = known.ID
			}
			ext.Attributes.Category = ExtRoleTools
			if isKnown {
				ext.Attributes.Category = ExtRoleAgent
			}
			for _, c := range contrib {
				if agentContributions[c] {
					ext.Attributes.Category = ExtRoleAgent
				}
			}
			if d.Builtin {
				ext.Attributes.Scope = "builtin"
			} else {
				ext.Attributes.Scope = "user"
			}
			ext.Evidence = []contracts.Evidence{ev(scannerExt, "extension "+id+" installed", contracts.BasisObserved, mp, "")}
			if ext.Version != "" {
				ext.Evidence = append(ext.Evidence, ev(scannerExt, "version from manifest", contracts.BasisDeclared, mp, "version"))
			}
			if isKnown {
				ext.Evidence = append(ext.Evidence, ev(scannerExt, "known AI extension id", contracts.BasisInferred, mp, ""))
			}
			if len(contrib) > 0 {
				ext.Evidence = append(ext.Evidence, ev(scannerExt, "manifest contributes "+strings.Join(contrib, ", "), contracts.BasisDeclared, mp, "contributes"))
			}
			b.entity(ext)
			if hostID != "" {
				b.edge(hostID, contracts.RelUses, ext.ID, contracts.EdgeConfigured, ev(scannerExt, "installed in this editor's extensions directory", contracts.BasisObserved, dir, ""))
			}
			if known.Agent != "" && known.Agent != d.Product {
				if e, ok := in.Registry.ByID(known.Agent); ok {
					ag := agentEntity(e)
					ag.Evidence = []contracts.Evidence{ev(scannerExt, "editor extension "+id+" installed", contracts.BasisObserved, mp, "")}
					b.entity(ag)
					b.edge(ext.ID, contracts.RelExposes, ag.ID, contracts.EdgeConfigured, ev(scannerExt, "extension embeds this agent", contracts.BasisInferred, mp, ""))
				}
			}
			for _, pid := range providerIDs(m.Contributes["mcpServerDefinitionProviders"]) {
				srv := contracts.NewEntity(contracts.KindMCPServer, "extmcp|"+dir+"|"+pid, pid)
				srv.Attributes.Scope = "extension"
				srv.Evidence = []contracts.Evidence{
					ev(scannerExt, "MCP server definition provider contributed by "+id, contracts.BasisDeclared, mp, "contributes.mcpServerDefinitionProviders"),
				}
				b.entity(srv)
				b.edge(ext.ID, contracts.RelExposes, srv.ID, contracts.EdgeConfigured, ev(scannerExt, "extension provides MCP server definitions at runtime", contracts.BasisDeclared, mp, "contributes.mcpServerDefinitionProviders"))
			}
		}
		status, reason := contracts.CoverageComplete, fmt.Sprintf("%d extensions read, %d AI-related", total, ai)
		if len(problems) > 0 {
			sort.Strings(problems)
			status, reason = contracts.CoveragePartial, reason+"; unreadable: "+strings.Join(problems, "; ")
		}
		b.cover(scannerExt, scope, status, reason)
	}
	b.cover(scannerExt, "extension-mcp-servers", contracts.CoverageUnavailable, "servers that extensions register at runtime (mcpServerDefinitionProviders) are only known by provider id; their commands are not visible without running the editor")
	return b.result(), nil
}

// readObsolete reads VS Code's ".obsolete" list of uninstalled extension
// dirs that have not been deleted yet.
func readObsolete(f fsview.FS, dir string) map[string]bool {
	out := map[string]bool{}
	data, err := fsview.ReadFile(f, fsview.Join(dir, ".obsolete"), 1<<20)
	if err != nil {
		return out
	}
	var m map[string]bool
	if json.Unmarshal(data, &m) == nil {
		for k, v := range m {
			if v {
				out[k] = true
			}
		}
	}
	return out
}

func providerIDs(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var list []struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(raw, &list) != nil {
		return nil
	}
	var out []string
	for _, p := range list {
		if p.ID != "" {
			out = append(out, p.ID)
		}
	}
	return out
}
