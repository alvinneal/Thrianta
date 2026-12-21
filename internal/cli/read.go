package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/inventory"
	"github.com/alvinneal/Thrianta/internal/store"
)

func (a *App) cmdCoverage(args []string) error {
	fs := a.flags("coverage")
	scanID := fs.String("scan", "", "scan id (default: latest)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if err := a.open(); err != nil {
		return err
	}
	id := *scanID
	if id == "" {
		sc, err := a.st.LatestCompleteScan()
		if err != nil {
			return errors.New("no completed scan yet; run 'thrianta scan'")
		}
		id = sc.ID
	} else if _, err := a.st.GetScan(id); err != nil {
		return err
	}
	cov, err := a.st.Coverage(id)
	if err != nil {
		return err
	}
	if a.json {
		return a.printJSON(map[string]any{"scan_id": id, "coverage": cov})
	}
	counts := map[contracts.CoverageStatus]int{}
	for _, c := range cov {
		counts[c.Status]++
	}
	fmt.Fprintf(a.Out, "Coverage for %s: %d complete, %d partial, %d unavailable\n\n", id, counts[contracts.CoverageComplete], counts[contracts.CoveragePartial], counts[contracts.CoverageUnavailable])
	for _, st := range []contracts.CoverageStatus{contracts.CoverageUnavailable, contracts.CoveragePartial, contracts.CoverageComplete} {
		if counts[st] == 0 {
			continue
		}
		fmt.Fprintf(a.Out, "%s:\n", strings.ToUpper(string(st)))
		tw := tabwriter.NewWriter(a.Out, 2, 4, 2, ' ', 0)
		for _, c := range cov {
			if c.Status == st {
				fmt.Fprintf(tw, "  %s\t%s\t%s\n", c.Scanner, c.Scope, c.Reason)
			}
		}
		tw.Flush()
		fmt.Fprintln(a.Out)
	}
	return nil
}

func (a *App) cmdChanges(args []string) error {
	fs := a.flags("changes")
	since := fs.String("since", "", "only changes after this scan id")
	all := fs.Bool("all", false, "include runtime changes (processes starting/stopping)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if err := a.open(); err != nil {
		return err
	}
	ch, err := a.st.Changes(*since)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("unknown scan %q", *since)
		}
		return err
	}
	if !*all {
		kept := ch[:0]
		for _, c := range ch {
			if !inventory.IsRuntime(c) {
				kept = append(kept, c)
			}
		}
		ch = kept
	}
	if a.json {
		return a.printJSON(map[string]any{"since": *since, "changes": ch})
	}
	if len(ch) == 0 {
		fmt.Fprintln(a.Out, "No changes.")
		return nil
	}
	cur := ""
	for _, c := range ch {
		if c.ScanID != cur {
			cur = c.ScanID
			fmt.Fprintf(a.Out, "%s:\n", cur)
		}
		fmt.Fprintf(a.Out, "  %s\n", describeChange(c))
	}
	return nil
}

func describeChange(c contracts.ChangeEvent) string {
	label := fmt.Sprintf("%s %q (%s)", c.Kind, c.Name, c.EntityID[:min(12, len(c.EntityID))])
	switch c.Type {
	case contracts.ChangeAdded:
		switch {
		case c.Kind == contracts.KindCredentialRef:
			return "+ new credential reference " + label
		case c.Field == "edge":
			return "+ new edge " + c.After
		}
		return "+ added " + label
	case contracts.ChangeRemoved:
		if c.Field == "edge" {
			return "- removed edge " + c.Before
		}
		return "- removed " + label
	}
	switch c.Field {
	case inventory.FieldRunning:
		if c.After == "true" {
			return "> started " + label
		}
		return "> stopped " + label
	case inventory.FieldEdgeState:
		return fmt.Sprintf("> edge %s: %s -> %s", c.Name, c.Before, c.After)
	case "unpinned":
		return fmt.Sprintf("! new unpinned launcher: %s (%s)", label, c.After)
	case "version":
		return fmt.Sprintf("~ version changed %s: %s -> %s", label, orDash(c.Before), orDash(c.After))
	case "config":
		return fmt.Sprintf("~ config changed %s: %s", label, configDelta(c.Before, c.After))
	case "sha256":
		return fmt.Sprintf("~ hash changed %s: %s -> %s", label, short(c.Before), short(c.After))
	}
	return fmt.Sprintf("~ %s changed %s: %s -> %s", c.Field, label, orDash(c.Before), orDash(c.After))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func (a *App) cmdGraph(args []string) error {
	fs := a.flags("graph")
	format := fs.String("format", "text", "text | json | dot")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if err := a.open(); err != nil {
		return err
	}
	inv, err := a.st.Current()
	if err != nil {
		return err
	}
	g := inventory.BuildGraph(inv)
	f := *format
	if a.json {
		f = "json"
	}
	switch f {
	case "json":
		return a.printJSON(g)
	case "dot":
		inventory.WriteDOT(a.Out, g)
	case "text":
		inventory.WriteText(a.Out, g)
	default:
		return usageError{"graph: --format must be text, json or dot"}
	}
	return nil
}

// configDelta summarizes which MCP server config fields changed.
func configDelta(before, after string) string {
	var a, b map[string]any
	if json.Unmarshal([]byte(before), &a) != nil || json.Unmarshal([]byte(after), &b) != nil {
		return before + " -> " + after
	}
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	var parts []string
	for _, k := range sortedKeys(keys) {
		x, _ := json.Marshal(a[k])
		y, _ := json.Marshal(b[k])
		if string(x) == string(y) || k == "launcher" {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s %s -> %s", k, compactVal(a[k]), compactVal(b[k])))
	}
	if len(parts) == 0 {
		return "launcher details changed"
	}
	return strings.Join(parts, "; ")
}

func compactVal(v any) string {
	switch x := v.(type) {
	case nil:
		return "-"
	case string:
		return x
	case []any:
		var s []string
		for _, e := range x {
			s = append(s, fmt.Sprint(e))
		}
		return "[" + strings.Join(s, " ") + "]"
	}
	b, _ := json.Marshal(v)
	return string(b)
}
