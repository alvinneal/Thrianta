package inventory

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

// GraphDoc is the JSON graph: nodes plus edges grouped by state so that
// configured and observed relations are never conflated.
type GraphDoc struct {
	SchemaVersion string           `json:"schema_version"`
	ScanID        string           `json:"scan_id,omitempty"`
	Nodes         []GraphNode      `json:"nodes"`
	Edges         GraphEdgesByType `json:"edges"`
}

type GraphNode struct {
	ID     string           `json:"id"`
	Kind   contracts.Kind   `json:"kind"`
	Name   string           `json:"name"`
	Status contracts.Status `json:"status"`
	Origin contracts.Origin `json:"origin"`
}

type GraphEdge struct {
	ID       string             `json:"id"`
	From     string             `json:"from"`
	To       string             `json:"to"`
	Relation contracts.Relation `json:"relation"`
	Basis    []contracts.Basis  `json:"basis"`
}

type GraphEdgesByType struct {
	Configured []GraphEdge `json:"configured"`
	Observed   []GraphEdge `json:"observed"`
	Both       []GraphEdge `json:"both"`
}

func BuildGraph(inv contracts.Inventory) GraphDoc {
	g := GraphDoc{SchemaVersion: contracts.SchemaVersion, ScanID: inv.ScanID, Nodes: []GraphNode{},
		Edges: GraphEdgesByType{Configured: []GraphEdge{}, Observed: []GraphEdge{}, Both: []GraphEdge{}}}
	ids := map[string]bool{}
	for _, e := range inv.Entities {
		ids[e.ID] = true
		g.Nodes = append(g.Nodes, GraphNode{e.ID, e.Kind, e.Name, e.Status, e.Origin})
	}
	for _, e := range inv.Edges {
		if !ids[e.From] || !ids[e.To] {
			continue
		}
		seen := map[contracts.Basis]bool{}
		var bases []contracts.Basis
		for _, ev := range e.Evidence {
			if !seen[ev.Basis] {
				seen[ev.Basis] = true
				bases = append(bases, ev.Basis)
			}
		}
		sort.Slice(bases, func(i, j int) bool { return bases[i] < bases[j] })
		ge := GraphEdge{e.ID, e.From, e.To, e.Relation, bases}
		switch e.State {
		case contracts.EdgeObserved:
			g.Edges.Observed = append(g.Edges.Observed, ge)
		case contracts.EdgeBoth:
			g.Edges.Both = append(g.Edges.Both, ge)
		default:
			g.Edges.Configured = append(g.Edges.Configured, ge)
		}
	}
	return g
}

var kindShape = map[contracts.Kind]string{
	contracts.KindAgent: "box", contracts.KindMCPServer: "component", contracts.KindExecutable: "cds",
	contracts.KindExtension: "tab", contracts.KindCredentialRef: "septagon", contracts.KindConfigSource: "note",
	contracts.KindIntegration: "box3d", contracts.KindTool: "ellipse",
}

func dotQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}

// WriteDOT renders Graphviz DOT. Configured edges are dashed, observed edges
// solid, edges that are both configured and observed are bold.
func WriteDOT(w io.Writer, g GraphDoc) {
	fmt.Fprintln(w, "digraph thrianta {")
	fmt.Fprintln(w, `  rankdir=LR; node [fontname="Helvetica",fontsize=10]; edge [fontname="Helvetica",fontsize=9];`)
	for _, n := range g.Nodes {
		style := ""
		if n.Origin == contracts.OriginManual {
			style = `,style="filled",fillcolor="lightyellow"`
		}
		if n.Status == contracts.StatusRunning {
			style += `,color="darkgreen",penwidth=2`
		}
		if n.Status == contracts.StatusDisabled || n.Status == contracts.StatusMissing {
			style += `,fontcolor="gray50",color="gray50"`
		}
		fmt.Fprintf(w, "  %s [label=%s,shape=%s%s];\n", dotQuote(n.ID), dotQuote(fmt.Sprintf("%s\n(%s)", n.Name, n.Kind)), kindShape[n.Kind], style)
	}
	emit := func(es []GraphEdge, attrs string) {
		for _, e := range es {
			fmt.Fprintf(w, "  %s -> %s [label=%s%s];\n", dotQuote(e.From), dotQuote(e.To), dotQuote(string(e.Relation)), attrs)
		}
	}
	fmt.Fprintln(w, "  // configured (declared in config, not seen running)")
	emit(g.Edges.Configured, `,style="dashed",color="gray40"`)
	fmt.Fprintln(w, "  // observed (seen at runtime only)")
	emit(g.Edges.Observed, `,style="solid",color="blue"`)
	fmt.Fprintln(w, "  // both configured and observed")
	emit(g.Edges.Both, `,style="bold",color="darkgreen"`)
	fmt.Fprintln(w, "}")
}

// WriteText renders the graph as readable text grouped by edge state.
func WriteText(w io.Writer, g GraphDoc) {
	names := map[string]string{}
	for _, n := range g.Nodes {
		names[n.ID] = fmt.Sprintf("%s [%s]", n.Name, n.Kind)
	}
	sec := func(title string, es []GraphEdge) {
		fmt.Fprintf(w, "%s (%d)\n", title, len(es))
		lines := make([]string, 0, len(es))
		for _, e := range es {
			lines = append(lines, fmt.Sprintf("  %s --%s--> %s", names[e.From], e.Relation, names[e.To]))
		}
		sort.Strings(lines)
		for _, l := range lines {
			fmt.Fprintln(w, l)
		}
	}
	fmt.Fprintf(w, "%d nodes\n", len(g.Nodes))
	sec("Configured edges", g.Edges.Configured)
	sec("Observed edges", g.Edges.Observed)
	sec("Configured and observed edges", g.Edges.Both)
}
