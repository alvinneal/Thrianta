package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"time"

	"github.com/alvinneal/Thrianta/internal/audit"
	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/discovery"
	"github.com/alvinneal/Thrianta/internal/discovery/registry"
	"github.com/alvinneal/Thrianta/internal/fsview"
	"github.com/alvinneal/Thrianta/internal/inventory"
	"github.com/alvinneal/Thrianta/internal/platform"
	"github.com/alvinneal/Thrianta/internal/runner"
	"github.com/alvinneal/Thrianta/internal/store"
)

// ScanSetup lets tests replace the machine view used by a scan.
type ScanSetup struct {
	Input *discovery.Input
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

type scanSummary struct {
	Scan     contracts.Scan          `json:"scan"`
	Counts   map[contracts.Kind]int  `json:"counts"`
	Running  int                     `json:"running"`
	Changes  []contracts.ChangeEvent `json:"changes"`
	Baseline bool                    `json:"baseline"`
	Coverage map[string]int          `json:"coverage"`
}

func (a *App) cmdScan(args []string) error {
	fs := a.flags("scan")
	probe := fs.Bool("probe-versions", false, "run allowlisted '<binary> --version' (no shell, empty env, timeout)")
	var projects multiFlag
	fs.Var(&projects, "project", "also check project-scoped configs in this dir (repeatable)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{"scan: unexpected arguments " + strings.Join(pos, " ")}
	}
	reg, err := registry.Load()
	if err != nil {
		return err
	}
	if err := a.open(); err != nil {
		return err
	}
	manual, err := a.st.ManualEntries()
	if err != nil {
		return err
	}
	var projs []string
	for _, p := range projects {
		ap, err := absPath(a.Cwd, p)
		if err != nil {
			return err
		}
		projs = append(projs, ap)
	}
	var run runner.Runner = &runner.Deny{}
	if *probe {
		run = runner.NewProbe(reg.ProbeAllowlist())
	}
	in := &discovery.Input{
		OS: a.GOOS, FS: fsview.Host(), Env: a.Env, Paths: platform.NewResolver(a.GOOS, a.Env), Registry: reg, Manual: manual,
		Projects: projs, Procs: platform.HostProcessLister(), Exts: platform.DefaultExtensionLocator(), Runner: run,
		ProbeVersions: *probe, RequireExecBit: true,
	}
	if a.ScanHook != nil {
		a.ScanHook(&ScanSetup{Input: in})
	}
	actor := a.Actor()
	sc, err := a.st.BeginScan(contracts.Scan{Started: time.Now().UTC(), OS: in.OS, Actor: actor, ProbeVersions: *probe})
	if err != nil {
		return err
	}
	if _, err := a.log.Append(actor, audit.TypeScanStarted, map[string]any{"scan_id": sc.ID, "os": sc.OS, "probe_versions": sc.ProbeVersions, "projects": len(projs)}); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	res, err := discovery.Run(ctx, in, discovery.DefaultScanners())
	if err != nil {
		a.st.FailScan(sc.ID)
		a.log.Append(actor, audit.TypeScanFailed, map[string]string{"scan_id": sc.ID, "error": err.Error()})
		return err
	}
	sc.Finished = time.Now().UTC()
	sc.Coverage = res.Coverage
	detected := contracts.Inventory{SchemaVersion: contracts.SchemaVersion, ScanID: sc.ID, Entities: res.Entities, Edges: res.Edges, Coverage: res.Coverage}

	var prev contracts.Inventory
	baseline := true
	if last, err := a.st.LatestCompleteScan(); err == nil {
		if prev, err = a.st.Snapshot(last.ID); err != nil {
			return err
		}
		baseline = false
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	ann, err := a.st.Annotations()
	if err != nil {
		return err
	}
	final := inventory.Reconcile(inventory.ReconcileInput{Detected: detected, Manual: manual, Annotations: ann, Previous: prev, SeenAt: sc.Finished, FS: in.FS})
	var changes []contracts.ChangeEvent
	if !baseline {
		changes = inventory.Diff(prev, final, sc.ID)
	}
	if err := a.st.FinishScan(sc, detected, final, changes); err != nil {
		a.st.FailScan(sc.ID)
		return err
	}
	for _, c := range changes {
		if _, err := a.log.Append(actor, audit.TypeChange, c); err != nil {
			return err
		}
	}
	sum := summarize(sc, final, changes, baseline)
	if _, err := a.log.Append(actor, audit.TypeScanFinished, map[string]any{"scan_id": sc.ID, "entities": len(final.Entities), "edges": len(final.Edges), "changes": len(changes), "coverage": sum.Coverage}); err != nil {
		return err
	}
	if a.json {
		return a.printJSON(sum)
	}
	a.printScanSummary(sum, final)
	return nil
}

func summarize(sc contracts.Scan, inv contracts.Inventory, changes []contracts.ChangeEvent, baseline bool) scanSummary {
	s := scanSummary{Scan: sc, Counts: map[contracts.Kind]int{}, Changes: changes, Baseline: baseline, Coverage: map[string]int{}}
	if s.Changes == nil {
		s.Changes = []contracts.ChangeEvent{}
	}
	s.Scan.Coverage = nil
	for _, e := range inv.Entities {
		s.Counts[e.Kind]++
		if e.Status == contracts.StatusRunning {
			s.Running++
		}
	}
	for _, c := range inv.Coverage {
		s.Coverage[string(c.Status)]++
	}
	return s
}

func (a *App) printScanSummary(s scanSummary, inv contracts.Inventory) {
	w := a.Out
	fmt.Fprintf(w, "Scan %s complete (%s)\n\n", s.Scan.ID, s.Scan.Finished.Sub(s.Scan.Started).Round(time.Millisecond))
	var agents []contracts.Entity
	for _, e := range inv.Entities {
		if isAgentLike(e) || e.Kind == contracts.KindIntegration {
			agents = append(agents, e)
		}
	}
	sort.Slice(agents, func(i, j int) bool { return strings.ToLower(agents[i].Name) < strings.ToLower(agents[j].Name) })
	v := newView(inv)
	servers := map[string]int{}
	for _, ed := range inv.Edges {
		if ed.Relation == contracts.RelLaunches || ed.Relation == contracts.RelConnectsTo {
			for _, e := range inv.Entities {
				if e.ID == ed.To && e.Kind == contracts.KindMCPServer {
					servers[ed.From]++
				}
			}
		}
	}
	if len(agents) > 0 {
		fmt.Fprintln(w, "Agents and integrations:")
		for _, e := range agents {
			extra := []string{string(e.Status)}
			if e.Version != "" {
				extra = append(extra, "v"+e.Version)
			}
			if e.Origin == contracts.OriginManual {
				extra = append(extra, "added by you")
			}
			if e.Kind == contracts.KindExtension {
				extra = append(extra, "editor extension")
			}
			if h := v.howFound(e); strings.HasPrefix(h, "deduced") {
				extra = append(extra, h)
			}
			if n := servers[e.ID]; n > 0 {
				extra = append(extra, plural(n, "MCP server"))
			}
			fmt.Fprintf(w, "  %-24s %s\n", e.Name, strings.Join(extra, ", "))
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "Found: %s\n", v.counts(inv.Entities))
	fmt.Fprintf(w, "Blind spots: %d areas not inspected, %d only partly (see 'thrianta coverage')\n", s.Coverage["unavailable"], s.Coverage["partial"])
	if s.Baseline {
		fmt.Fprintln(w, "Changes: first scan, recorded as the baseline")
		return
	}
	var shown []contracts.ChangeEvent
	runtime := 0
	for _, c := range s.Changes {
		if inventory.IsRuntime(c) {
			runtime++
			continue
		}
		shown = append(shown, c)
	}
	fmt.Fprintf(w, "Changes since previous scan: %d (+%d runtime start/stop)\n", len(shown), runtime)
	for i, c := range shown {
		if i == 20 {
			fmt.Fprintf(w, "  ... %d more (thrianta changes --since %s)\n", len(shown)-20, prevScanID(s.Scan.ID))
			break
		}
		fmt.Fprintf(w, "  %s\n", describeChange(c))
	}
}

func prevScanID(id string) string {
	var n int
	fmt.Sscanf(strings.TrimPrefix(id, "scan-"), "%d", &n)
	if n <= 1 {
		return id
	}
	return fmt.Sprintf("scan-%06d", n-1)
}

func absPath(cwd, p string) (string, error) {
	if fsview.IsAbs(p) {
		return fsview.Clean(p), nil
	}
	if cwd == "" {
		return "", fmt.Errorf("relative path %q needs a working directory", p)
	}
	return fsview.Join(fsview.Clean(cwd), p), nil
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
