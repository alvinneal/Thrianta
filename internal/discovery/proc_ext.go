package discovery

import (
	"fmt"
	"sort"
	"strings"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/fsview"
	"github.com/alvinneal/Thrianta/internal/platform"
)

// markRunningExtensions finds editor extensions that are active right now.
// An extension counts as running when, below a running editor process:
//   - a process runs code from the extension's own directory, or
//   - a process has one of the helper names the registry lists for it
//     (e.g. copilot-runtime for GitHub Copilot Chat).
//
// Both are direct observations of the process table.
func markRunningExtensions(b *builder, in *Input, prior *Result, procs map[int32]*platform.Process, children map[int32][]int32, matches map[string]*agentMatch) {
	if prior == nil {
		return
	}
	hostOf := map[string]string{} // extension id -> editor agent id
	for _, ed := range prior.Edges {
		if ed.Relation == contracts.RelUses {
			hostOf[ed.To] = ed.From
		}
	}
	for i := range prior.Entities {
		ext := prior.Entities[i]
		if ext.Kind != contracts.KindExtension || ext.Path == "" {
			continue
		}
		host := matches[hostOf[ext.ID]]
		if host == nil {
			continue // editor not running
		}
		names := map[string]bool{}
		if known, ok := in.Registry.ExtensionByID(ext.Attributes.RegistryID); ok && ext.Attributes.RegistryID != "" {
			for _, n := range known.ProcessNames {
				names[strings.ToLower(n)] = true
			}
		}
		var pids []int32
		var facts []contracts.Evidence
		done := map[int32]bool{}
		for _, root := range host.pids {
			walkDescendants(root, children, 10, func(pid int32) {
				p := procs[pid]
				if p == nil || done[pid] {
					return
				}
				done[pid] = true
				switch {
				case runsFrom(*p, ext.Path):
					pids = append(pids, pid)
					facts = append(facts, pev(scannerProc, fmt.Sprintf("process %q runs code from this extension's directory, under %s", p.Name, host.name), contracts.BasisObserved, pid))
				case names[strings.ToLower(stripScriptExt(p.Name))] || (p.Exe != "" && names[strings.ToLower(stripScriptExt(fsview.Base(p.Exe)))]):
					pids = append(pids, pid)
					facts = append(facts, pev(scannerProc, fmt.Sprintf("helper process %q of this extension is running under %s", p.Name, host.name), contracts.BasisObserved, pid))
				}
			})
		}
		if len(pids) == 0 {
			continue
		}
		sort.Slice(pids, func(i, j int) bool { return pids[i] < pids[j] })
		e := contracts.NewEntity(contracts.KindExtension, ext.IdentityKey, ext.Name)
		e.Status = contracts.StatusRunning
		e.Attributes.PIDs = pids
		e.Evidence = facts
		b.entity(e)
		b.edge(host.entityID, contracts.RelUses, ext.ID, contracts.EdgeObserved, facts[0])
	}
}

// runsFrom reports whether the process executable or its script lives in dir.
func runsFrom(p platform.Process, dir string) bool {
	if p.Exe != "" && fsview.HasPrefixDir(p.Exe, dir) {
		return true
	}
	for i, a := range p.Cmdline {
		if i > 2 {
			break
		}
		if fsview.IsAbs(a) && fsview.HasPrefixDir(a, dir) {
			return true
		}
	}
	return false
}

func walkDescendants(root int32, children map[int32][]int32, maxDepth int, fn func(int32)) {
	type item struct {
		pid   int32
		depth int
	}
	queue := []item{{root, 0}}
	seen := map[int32]bool{root: true}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= maxDepth {
			continue
		}
		for _, c := range children[cur.pid] {
			if seen[c] {
				continue
			}
			seen[c] = true
			fn(c)
			queue = append(queue, item{c, cur.depth + 1})
		}
	}
}
