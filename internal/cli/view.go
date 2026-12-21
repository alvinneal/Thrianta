package cli

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/discovery"
)

// This file turns the inventory into the plain-language views the CLI
// prints. The stored data and the JSON output are unchanged; only the text
// presentation lives here.

// Plain words for evidence bases, used in all text output.
func basisWord(b contracts.Basis) string {
	switch b {
	case contracts.BasisObserved:
		return "seen"
	case contracts.BasisDeclared:
		return "stated"
	case contracts.BasisInferred:
		return "deduced"
	}
	return string(b)
}

const basisLegend = "seen = observed directly (a file, a running process); stated = written in a config file or by you; deduced = concluded by a rule, could be wrong"

// section groups entities in the list view.
type section struct {
	title  string
	note   string
	member func(contracts.Entity) bool
	hidden bool // only with --all (or --kind)
	noun   string
}

func isAgentLike(e contracts.Entity) bool {
	return e.Kind == contracts.KindAgent || (e.Kind == contracts.KindExtension && e.Attributes.Category == discovery.ExtRoleAgent)
}

var sections = []section{
	{title: "AGENTS", member: isAgentLike, noun: "agent"},
	{title: "MCP SERVERS", member: func(e contracts.Entity) bool { return e.Kind == contracts.KindMCPServer }, noun: "MCP server"},
	{title: "MODEL RUNTIMES AND INTEGRATIONS", member: func(e contracts.Entity) bool { return e.Kind == contracts.KindIntegration }, noun: "integration"},
	{title: "CREDENTIALS", note: "names and locations only; values are never read", member: func(e contracts.Entity) bool { return e.Kind == contracts.KindCredentialRef }, noun: "credential reference"},
	{title: "AI TOOL EXTENSIONS", note: "extensions that give tools to an agent but are not agents", hidden: true, noun: "AI tool extension",
		member: func(e contracts.Entity) bool { return e.Kind == contracts.KindExtension && !isAgentLike(e) }},
	{title: "PROGRAMS", note: "runtimes MCP servers launch through, and tools that reach code hosting, containers, cloud and databases", hidden: true, noun: "program",
		member: func(e contracts.Entity) bool {
			return e.Kind == contracts.KindExecutable || e.Kind == contracts.KindTool
		}},
	{title: "CONFIG FILES", hidden: true, noun: "config file", member: func(e contracts.Entity) bool { return e.Kind == contracts.KindConfigSource }},
}

// view indexes an inventory for rendering.
type view struct {
	inv  contracts.Inventory
	byID map[string]contracts.Entity
	in   map[string][]contracts.Edge
	out  map[string][]contracts.Edge
}

func newView(inv contracts.Inventory) *view {
	v := &view{inv: inv, byID: map[string]contracts.Entity{}, in: map[string][]contracts.Edge{}, out: map[string][]contracts.Edge{}}
	for _, e := range inv.Entities {
		v.byID[e.ID] = e
	}
	for _, ed := range inv.Edges {
		v.in[ed.To] = append(v.in[ed.To], ed)
		v.out[ed.From] = append(v.out[ed.From], ed)
	}
	return v
}

// howFound says in a few words how Thrianta knows about an entity.
func (v *view) howFound(e contracts.Entity) string {
	if e.Origin == contracts.OriginManual {
		if e.Attributes.Detected {
			return "added by you, also detected"
		}
		return "added by you"
	}
	switch {
	case e.Attributes.Category == "unrecognized" || strings.HasPrefix(e.Attributes.Category, "framework:"):
		var why []string
		for _, ev := range e.Evidence {
			switch {
			case strings.Contains(ev.Fact, "MCP client"):
				why = appendOnce(why, "starts MCP servers")
			case strings.Contains(ev.Fact, "agent framework"):
				why = appendOnce(why, "runs "+strings.TrimPrefix(e.Attributes.Category, "framework:"))
			case strings.Contains(ev.Fact, "local model runtime"):
				why = appendOnce(why, "talks to a local model")
			}
		}
		return "deduced: " + strings.Join(why, ", ")
	case e.Kind == contracts.KindExtension:
		if e.Status == contracts.StatusRunning {
			return "editor extension, its process is running"
		}
		return "editor extension"
	case e.Status == contracts.StatusRunning:
		return "running process"
	}
	scanners := map[string]bool{}
	for _, ev := range e.Evidence {
		scanners[ev.Scanner] = true
	}
	switch {
	case scanners["executable"]:
		return "program installed"
	case scanners["config"]:
		return "config file"
	case scanners["extension"]:
		return "editor extension"
	case scanners["credential"]:
		return "environment variable"
	}
	return "-"
}

func appendOnce(s []string, x string) []string {
	for _, y := range s {
		if y == x {
			return s
		}
	}
	return append(s, x)
}

// where says where an entity lives.
func (v *view) where(e contracts.Entity) string {
	switch {
	case e.Kind == contracts.KindExtension:
		for _, ed := range v.in[e.ID] {
			if h, ok := v.byID[ed.From]; ok && ed.Relation == contracts.RelUses {
				return "in " + h.Name
			}
		}
	case e.Kind == contracts.KindCredentialRef:
		if e.Attributes.CredentialSource == "env" || e.Path == "" {
			return "environment variable"
		}
		if len(e.Attributes.KeyPaths) > 0 {
			return e.Path + " (" + strings.Join(e.Attributes.KeyPaths, ", ") + ")"
		}
	case e.Kind == contracts.KindMCPServer:
		if e.Attributes.URL != "" {
			return e.Attributes.URL
		}
		if e.Attributes.Command != "" {
			return shorten(strings.TrimSpace(e.Attributes.Command+" "+strings.Join(e.Attributes.Args, " ")), 60)
		}
		if e.Attributes.Scope == "extension" {
			return "provided by an extension at runtime"
		}
	}
	if e.Path != "" {
		return e.Path
	}
	return "-"
}

// usedBy lists the agents (or extensions) that start, expose or connect to e.
func (v *view) usedBy(e contracts.Entity) string {
	var names []string
	for _, ed := range v.in[e.ID] {
		switch ed.Relation {
		case contracts.RelLaunches, contracts.RelExposes, contracts.RelConnectsTo, contracts.RelUses:
			if f, ok := v.byID[ed.From]; ok && f.Kind != contracts.KindConfigSource && f.Kind != contracts.KindExecutable {
				names = appendOnce(names, f.Name)
			}
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return "-"
	}
	return strings.Join(names, ", ")
}

func (v *view) notes(e contracts.Entity) string {
	var n []string
	if e.Attributes.Unpinned {
		n = append(n, "UNPINNED: fetches the newest package on every start")
	}
	if e.Attributes.ValuePresent != nil && !*e.Attributes.ValuePresent {
		n = append(n, "empty")
	}
	if len(e.Tags) > 0 {
		n = append(n, "tags: "+strings.Join(e.Tags, ","))
	}
	return strings.Join(n, "; ")
}

func shorten(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}

func sortEntities(list []contracts.Entity) {
	rank := map[contracts.Status]int{contracts.StatusRunning: 0, contracts.StatusPresent: 1, contracts.StatusDisabled: 2, contracts.StatusMissing: 3}
	sort.SliceStable(list, func(i, j int) bool {
		if rank[list[i].Status] != rank[list[j].Status] {
			return rank[list[i].Status] < rank[list[j].Status]
		}
		return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name)
	})
}

// renderList prints the grouped inventory. all shows hidden sections too.
func (v *view) renderList(w io.Writer, entities []contracts.Entity, all bool) {
	hidden := map[string]int{}
	var hiddenOrder []string
	printed := 0
	for _, s := range sections {
		var list []contracts.Entity
		for _, e := range entities {
			if s.member(e) {
				list = append(list, e)
			}
		}
		if len(list) == 0 {
			continue
		}
		if s.hidden && !all {
			if hidden[s.noun] == 0 {
				hiddenOrder = append(hiddenOrder, s.noun)
			}
			hidden[s.noun] += len(list)
			continue
		}
		sortEntities(list)
		title := fmt.Sprintf("%s (%d)", s.title, len(list))
		if s.note != "" {
			title += "  " + s.note
		}
		if printed > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintln(w, title)
		printed++
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		switch s.title {
		case "AGENTS":
			fmt.Fprintln(tw, "  ID\tNAME\tSTATUS\tVERSION\tHOW FOUND\tWHERE")
			for _, e := range list {
				fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n", e.ID[:12], e.Name, e.Status, orDash(e.Version), v.howFound(e), v.where(e))
			}
		case "MCP SERVERS":
			fmt.Fprintln(tw, "  ID\tNAME\tSTATUS\tUSED BY\tRUNS\tNOTE")
			for _, e := range list {
				fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n", e.ID[:12], e.Name, e.Status, v.usedBy(e), v.where(e), v.notes(e))
			}
		case "CREDENTIALS":
			fmt.Fprintln(tw, "  ID\tNAME\tUSED BY\tWHERE")
			for _, e := range list {
				fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", e.ID[:12], e.Name, v.usedBy(e), v.where(e))
			}
		case "PROGRAMS":
			fmt.Fprintln(tw, "  ID\tNAME\tSTATUS\tVERSION\tTYPE\tPATH")
			for _, e := range list {
				fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n", e.ID[:12], e.Name, e.Status, orDash(e.Version), orDash(e.Attributes.Category), orDash(e.Path))
			}
		default:
			fmt.Fprintln(tw, "  ID\tNAME\tSTATUS\tWHERE")
			for _, e := range list {
				fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", e.ID[:12], e.Name, e.Status, v.where(e))
			}
		}
		tw.Flush()
	}
	if printed == 0 && len(hidden) == 0 {
		fmt.Fprintln(w, "Nothing found. Run 'thrianta scan' or 'thrianta inventory add'.")
		return
	}
	fmt.Fprintln(w)
	if len(hidden) > 0 {
		var parts []string
		for _, n := range hiddenOrder {
			if hidden[n] == 1 {
				parts = append(parts, "1 "+n)
			} else {
				parts = append(parts, fmt.Sprintf("%d %ss", hidden[n], n))
			}
		}
		fmt.Fprintf(w, "Also recorded, not shown: %s. Show them with --all.\n", strings.Join(parts, ", "))
	}
	fmt.Fprintln(w, "STATUS: running = seen in the process list; present = installed or configured, not running; disabled = turned off in config or by you; missing = registered by you but not found.")
	fmt.Fprintln(w, "Details and evidence for one entry: thrianta inventory show <ID or name>")
}

// counts summarizes the inventory by section, in plain words.
func (v *view) counts(entities []contracts.Entity) string {
	var shown, hidden []string
	running := 0
	for _, e := range entities {
		if isAgentLike(e) && e.Status == contracts.StatusRunning {
			running++
		}
	}
	nHidden := 0
	for _, s := range sections {
		n := 0
		for _, e := range entities {
			if s.member(e) {
				n++
			}
		}
		if n == 0 {
			continue
		}
		if s.hidden {
			nHidden += n
			hidden = append(hidden, s.noun+"s")
			continue
		}
		w := fmt.Sprintf("%d %s", n, s.noun)
		if n != 1 {
			w += "s"
		}
		if s.noun == "agent" {
			w += fmt.Sprintf(" (%d running)", running)
		}
		shown = append(shown, w)
	}
	out := strings.Join(shown, ", ")
	if nHidden > 0 {
		out += fmt.Sprintf("; plus %d supporting entries (%s), see 'thrianta inventory list --all'", nHidden, strings.Join(hidden, ", "))
	}
	return out
}
