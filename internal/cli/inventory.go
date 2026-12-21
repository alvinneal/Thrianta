package cli

import (
	"fmt"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

func (a *App) cmdInventory(sub string, args []string) error {
	switch sub {
	case "list", "ls":
		return a.invList(args)
	case "show":
		return a.invShow(args)
	case "export":
		return a.invExport(args)
	case "add":
		return a.invAdd(args)
	case "edit":
		return a.invEdit(args)
	case "tag":
		return a.invTag(args)
	case "disable":
		return a.invDisable(args)
	case "remove", "rm":
		return a.invRemove(args)
	}
	return usageError{fmt.Sprintf("inventory: unknown subcommand %q", sub)}
}

// resolve finds an entity by ID, unique ID prefix, unique name, or (last)
// unique case-insensitive part of a name.
func resolve(inv contracts.Inventory, ref string) (contracts.Entity, error) {
	ref = strings.TrimSpace(ref)
	var byPrefix, byName, byPart []contracts.Entity
	for _, e := range inv.Entities {
		if e.ID == ref {
			return e, nil
		}
		if len(ref) >= 4 && strings.HasPrefix(e.ID, ref) {
			byPrefix = append(byPrefix, e)
		}
		if strings.EqualFold(e.Name, ref) || e.IdentityKey == ref {
			byName = append(byName, e)
		}
		if len(ref) >= 3 && strings.Contains(strings.ToLower(e.Name), strings.ToLower(ref)) {
			byPart = append(byPart, e)
		}
	}
	for _, set := range [][]contracts.Entity{byPrefix, byName, byPart} {
		if len(set) == 1 {
			return set[0], nil
		}
		if len(set) > 1 {
			var c []string
			for _, e := range set {
				c = append(c, fmt.Sprintf("%s (%s %s)", e.ID[:12], e.Kind, e.Name))
			}
			return contracts.Entity{}, fmt.Errorf("%q is ambiguous: %s", ref, strings.Join(c, ", "))
		}
	}
	return contracts.Entity{}, fmt.Errorf("no entity matches %q", ref)
}

func (a *App) invList(args []string) error {
	fs := a.flags("inventory list")
	kind := fs.String("kind", "", "filter by kind")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *kind != "" && !contracts.Kind(*kind).Valid() {
		return usageError{fmt.Sprintf("unknown kind %q", *kind)}
	}
	if err := a.open(); err != nil {
		return err
	}
	inv, err := a.st.Current()
	if err != nil {
		return err
	}
	var list []contracts.Entity
	for _, e := range inv.Entities {
		if *kind == "" || string(e.Kind) == *kind {
			list = append(list, e)
		}
	}
	order := map[contracts.Kind]int{}
	for i, k := range contracts.Kinds {
		order[k] = i
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].Kind != list[j].Kind {
			return order[list[i].Kind] < order[list[j].Kind]
		}
		return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name)
	})
	if a.json {
		if list == nil {
			list = []contracts.Entity{}
		}
		return a.printJSON(map[string]any{"schema_version": contracts.SchemaVersion, "scan_id": inv.ScanID, "entities": list})
	}
	if len(list) == 0 {
		fmt.Fprintln(a.Out, "Inventory is empty. Run 'thrianta scan' or 'thrianta inventory add'.")
		return nil
	}
	tw := tabwriter.NewWriter(a.Out, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tKIND\tNAME\tVERSION\tSTATUS\tORIGIN\tBASIS\tPATH")
	for _, e := range list {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", e.ID[:12], e.Kind, e.Name, orDash(e.Version), e.Status, e.Origin, bases(e.Evidence), orDash(e.Path))
	}
	tw.Flush()
	fmt.Fprintf(a.Out, "\n%d entities", len(list))
	if inv.ScanID != "" {
		fmt.Fprintf(a.Out, " (last scan %s)", inv.ScanID)
	}
	fmt.Fprintln(a.Out)
	return nil
}

func bases(ev []contracts.Evidence) string {
	seen := map[contracts.Basis]bool{}
	for _, e := range ev {
		seen[e.Basis] = true
	}
	var out []string
	for _, b := range []contracts.Basis{contracts.BasisObserved, contracts.BasisDeclared, contracts.BasisInferred} {
		if seen[b] {
			out = append(out, string(b))
		}
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ",")
}

func (a *App) invShow(args []string) error {
	fs := a.flags("inventory show")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError{"inventory show: exactly one id or name required"}
	}
	if err := a.open(); err != nil {
		return err
	}
	inv, err := a.st.Current()
	if err != nil {
		return err
	}
	e, err := resolve(inv, pos[0])
	if err != nil {
		return err
	}
	names := map[string]string{}
	for _, x := range inv.Entities {
		names[x.ID] = fmt.Sprintf("%s [%s]", x.Name, x.Kind)
	}
	var out, in []contracts.Edge
	for _, ed := range inv.Edges {
		if ed.From == e.ID {
			out = append(out, ed)
		}
		if ed.To == e.ID {
			in = append(in, ed)
		}
	}
	if a.json {
		if out == nil {
			out = []contracts.Edge{}
		}
		if in == nil {
			in = []contracts.Edge{}
		}
		return a.printJSON(map[string]any{"entity": e, "edges_out": out, "edges_in": in})
	}
	w := a.Out
	fmt.Fprintf(w, "%s  (%s)\n", e.Name, e.Kind)
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(w, "  %-15s %s\n", k+":", v)
		}
	}
	row("id", e.ID)
	row("identity key", e.IdentityKey)
	row("status", string(e.Status))
	row("origin", string(e.Origin))
	row("version", e.Version)
	row("install origin", string(e.InstallOrigin))
	row("path", e.Path)
	row("sha256", e.SHA256)
	if !e.FirstSeen.IsZero() {
		row("first seen", e.FirstSeen.Format("2006-01-02 15:04:05Z07:00"))
		row("last seen", e.LastSeen.Format("2006-01-02 15:04:05Z07:00"))
	}
	row("tags", strings.Join(e.Tags, ", "))
	row("notes", e.Notes)
	at := e.Attributes
	row("registry id", at.RegistryID)
	if at.RegistryVerified != nil {
		row("registry paths", map[bool]string{true: "verified against vendor docs", false: "NOT verified against vendor docs"}[*at.RegistryVerified])
	}
	row("category", at.Category)
	row("scope", at.Scope)
	row("project", at.ProjectPath)
	row("format", firstNonEmpty(at.ConfigFormat, at.MCPFormat))
	row("transport", at.Transport)
	row("command", at.Command)
	if len(at.Args) > 0 {
		row("args", strings.Join(at.Args, " "))
	}
	row("url", at.URL)
	row("env keys", strings.Join(at.EnvKeys, ", "))
	row("header keys", strings.Join(at.HeaderKeys, ", "))
	if l := at.Launcher; l != nil {
		row("launcher", fmt.Sprintf("%s %s (pin: %s%s)", l.Kind, l.Package, l.PinKind, map[bool]string{true: " " + l.Version, false: ""}[l.Version != ""]))
	}
	if at.Unpinned {
		row("supply chain", "UNPINNED launcher (package/image may change between runs)")
	}
	row("hooks", at.SupportsHooks)
	row("hook mechanism", at.HookMechanism)
	row("hook events", strings.Join(at.HookEvents, ", "))
	row("resolved path", at.ResolvedPath)
	if at.ValuePresent != nil {
		row("value present", fmt.Sprint(*at.ValuePresent))
	}
	row("value from", at.ValueRef)
	row("cred source", at.CredentialSource)
	row("key paths", strings.Join(at.KeyPaths, ", "))
	row("publisher", at.Publisher)
	row("contributes", strings.Join(at.Contributes, ", "))
	if len(at.Ports) > 0 {
		row("ports", fmt.Sprint(at.Ports))
	}
	if len(at.PIDs) > 0 {
		row("pids", fmt.Sprint(at.PIDs))
	}
	row("models dir", at.ModelsDir)
	row("models", strings.Join(at.Models, ", "))
	row("launch command", at.LaunchCommand)
	row("config paths", strings.Join(at.ConfigPaths, ", "))
	if e.Origin == contracts.OriginManual && at.Detected {
		row("detection", "also detected by scan (merged)")
	}
	fmt.Fprintln(w, "  evidence:")
	for _, ev := range e.Evidence {
		fmt.Fprintf(w, "    [%s] %s: %s%s\n", ev.Basis, ev.Scanner, ev.Fact, refString(ev.Ref))
	}
	edgeSec := func(title string, es []contracts.Edge, other func(contracts.Edge) string, arrow func(contracts.Edge) string) {
		if len(es) == 0 {
			return
		}
		fmt.Fprintf(w, "  %s:\n", title)
		for _, ed := range es {
			fmt.Fprintf(w, "    %s %s  (%s)\n", arrow(ed), names[other(ed)], ed.State)
		}
	}
	edgeSec("edges out", out, func(x contracts.Edge) string { return x.To }, func(x contracts.Edge) string { return "--" + string(x.Relation) + "-->" })
	edgeSec("edges in", in, func(x contracts.Edge) string { return x.From }, func(x contracts.Edge) string { return "<--" + string(x.Relation) + "--" })
	return nil
}

func refString(r contracts.Ref) string {
	var parts []string
	if r.File != "" {
		s := r.File
		if r.Key != "" {
			s += "#" + r.Key
		}
		parts = append(parts, s)
	} else if r.Key != "" {
		parts = append(parts, r.Key)
	}
	if r.PID != 0 {
		parts = append(parts, fmt.Sprintf("pid %d", r.PID))
	}
	if len(parts) == 0 {
		return ""
	}
	return "  (" + strings.Join(parts, ", ") + ")"
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func (a *App) invExport(args []string) error {
	fs := a.flags("inventory export")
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
	return a.printJSON(inv)
}
