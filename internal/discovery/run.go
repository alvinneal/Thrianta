package discovery

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/fsview"
)

// DefaultScanners returns the scanners in dependency order: later scanners
// see earlier results (the process scanner matches configured servers and
// known executables).
func DefaultScanners() []Scanner {
	return []Scanner{ConfigScanner{}, ExtensionScanner{}, ExecutableScanner{}, CredentialScanner{}, ProcessScanner{}}
}

// Run executes the scanners and merges their results. A failing scanner
// becomes an "unavailable" coverage entry; it never aborts the scan.
func Run(ctx context.Context, in *Input, scanners []Scanner) (*Result, error) {
	b := newBuilder()
	for _, s := range scanners {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		r, err := safeScan(ctx, s, in, b.result())
		if err != nil {
			b.cover(s.Name(), "*", contracts.CoverageUnavailable, "scanner failed: "+err.Error())
			continue
		}
		b.merge(r)
	}
	link(b)
	dropFolderOnlyAgents(b)
	return finalize(b), nil
}

func safeScan(ctx context.Context, s Scanner, in *Input, prior *Result) (r *Result, err error) {
	defer func() {
		if p := recover(); p != nil {
			r, err = nil, fmt.Errorf("panic: %v", p)
		}
	}()
	return s.Scan(ctx, in, prior)
}

// link adds edges that need facts from several scanners: a stdio MCP
// server whose command names a binary on the search path uses that
// executable.
func link(b *builder) {
	exeByName := map[string]*contracts.Entity{}
	exeByPath := map[string]*contracts.Entity{}
	for _, id := range sortedIDs(b) {
		e := b.ents[id]
		if e.Kind != contracts.KindExecutable {
			continue
		}
		exeByPath[e.Path] = e
		// first on the search path wins; launches-edge marks it as primary
		if _, ok := exeByName[strings.ToLower(e.Name)]; !ok || hasLaunchEdge(b, e.ID) {
			exeByName[strings.ToLower(e.Name)] = e
		}
	}
	for _, id := range sortedIDs(b) {
		e := b.ents[id]
		if e.Kind != contracts.KindMCPServer || e.Attributes.Transport != "stdio" || e.Attributes.Command == "" {
			continue
		}
		cmd := e.Attributes.Command
		var exe *contracts.Entity
		if fsview.IsAbs(cmd) {
			exe = exeByPath[fsview.Clean(cmd)]
		} else if !strings.ContainsAny(cmd, `/\`) {
			exe = exeByName[cmdBase(cmd)]
		}
		if exe != nil {
			b.edge(e.ID, contracts.RelUses, exe.ID, contracts.EdgeConfigured, ev("link", "launch command "+cmd+" resolves to this executable", contracts.BasisInferred, exe.Path, ""))
		}
	}
}

func hasLaunchEdge(b *builder, id string) bool {
	for _, e := range b.edges {
		if e.From == id && e.Relation == contracts.RelLaunches {
			return true
		}
	}
	return false
}

func sortedIDs(b *builder) []string {
	ids := make([]string, 0, len(b.ents))
	for id := range b.ents {
		ids = append(ids, id)
	}
	sortStrings(ids)
	return ids
}

// finalize drops edges whose endpoints are not in the inventory.
// dropFolderOnlyAgents removes agents whose only trace is their config
// folder: no program, no process, no config read from it, nothing linked.
// A folder can outlive an uninstall or be shared with another product
// (VS Code's Copilot writes ~/.copilot), so it does not show the agent is
// installed. The finding stays visible in coverage.
func dropFolderOnlyAgents(b *builder) {
	linked := map[string]bool{}
	for _, e := range b.edges {
		// That a key is set does not say that there is a program for it.
		if slices.ContainsFunc(e.Evidence, func(v contracts.Evidence) bool { return v.Scanner != scannerCred }) {
			linked[e.From], linked[e.To] = true, true
		}
	}
	var dropped []string
	for _, id := range sortedIDs(b) {
		e := b.ents[id]
		if e.Kind != contracts.KindAgent || e.Origin == contracts.OriginManual || e.Status != contracts.StatusPresent || linked[id] || len(e.Evidence) == 0 {
			continue
		}
		folderOnly := true
		where := ""
		for _, ev := range e.Evidence {
			if ev.Fact != factConfigDirPresent {
				folderOnly = false
				break
			}
			where = ev.Ref.File
		}
		if folderOnly {
			dropped = append(dropped, e.Name+" ("+where+")")
			delete(b.ents, id)
		}
	}
	if len(dropped) > 0 {
		b.cover(scannerConfig, "folder-only-agents", contracts.CoveragePartial,
			"only the config folder exists (the program is not installed or running, and the folder held no config for it), so these are not listed as agents. "+strings.Join(dropped, "; "))
	}
}

func finalize(b *builder) *Result {
	for id, e := range b.edges {
		if b.ents[e.From] == nil || b.ents[e.To] == nil {
			delete(b.edges, id)
		}
	}
	return b.result()
}
