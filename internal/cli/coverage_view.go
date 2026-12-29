package cli

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/discovery/registry"
)

// Readable names for coverage scopes. Agent scopes ("agent:<id>") and
// agent-specific notes ("<id>:<topic>") use the registry's display names.
var scopeLabels = map[string]string{
	"processes":             "Running programs",
	"process-environment":   "Environment of running programs",
	"remote-mcp-traffic":    "Traffic to remote MCP servers",
	"unrecognized-agents":   "Agents without a registry entry",
	"mcp-tools":             "Tools inside each MCP server",
	"projects":              "Project config files",
	"environment":           "Environment variables",
	"os-credential-stores":  "OS keychains",
	"versions":              "Program versions",
	"path":                  "Program search (PATH)",
	"extension-mcp-servers": "MCP servers added by editor extensions",
	"editors":               "Editor extensions",
	"editor-extensions":     "Running state of editor extensions",
	"agent-name-matches":    "Programs named like agents",
	"agent-name-processes":  "Processes named like agents",
	"folder-only-agents":    "Agent config folders without the agent",
}

var topicLabels = map[string]string{
	"plugins": "plugins", "extensions": "extensions", "running": "running state", "credentials": "login tokens",
	"config": "config files", "credentials:darwin-keychain": "logins in the macOS Keychain",
}

func scopeLabel(scope string, reg *registry.Registry) string {
	if l, ok := scopeLabels[scope]; ok {
		return l
	}
	name := func(id string) string {
		if reg != nil {
			if e, ok := reg.ByID(id); ok {
				return e.Name
			}
		}
		return id
	}
	switch {
	case strings.HasPrefix(scope, "agent:"):
		return name(strings.TrimPrefix(scope, "agent:"))
	case strings.HasPrefix(scope, "extensions:"):
		return "Extensions in " + strings.TrimPrefix(scope, "extensions:")
	case scope == "*":
		return "Whole scanner"
	}
	if id, topic, ok := strings.Cut(scope, ":"); ok {
		if t, ok := topicLabels[topic]; ok {
			topic = t
		}
		return name(id) + " " + topic
	}
	return scope
}

// renderCoverage prints what a scan could not see, most serious first.
func renderCoverage(w io.Writer, scanID string, cov []contracts.CoverageEntry, all bool) {
	reg, _ := registry.Load()
	groups := []struct {
		status contracts.CoverageStatus
		title  string
	}{
		{contracts.CoverageUnavailable, "NOT INSPECTED  (Thrianta does not look here, by design or not yet)"},
		{contracts.CoveragePartial, "PARTLY INSPECTED  (looked, but some of it could not be seen)"},
		{contracts.CoverageComplete, "FULLY INSPECTED"},
	}
	counts := map[contracts.CoverageStatus]int{}
	for _, c := range cov {
		counts[c.Status]++
	}
	fmt.Fprintf(w, "What scan %s could and could not see\n", scanID)
	for _, g := range groups {
		if counts[g.status] == 0 || (g.status == contracts.CoverageComplete && !all) {
			continue
		}
		var rows [][2]string
		for _, c := range cov {
			if c.Status == g.status {
				rows = append(rows, [2]string{scopeLabel(c.Scope, reg), orDash(c.Reason)})
			}
		}
		sort.SliceStable(rows, func(i, j int) bool { return rows[i][0] < rows[j][0] })
		fmt.Fprintf(w, "\n%s: %d\n", g.title, len(rows))
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for _, r := range rows {
			fmt.Fprintf(tw, "  %s\t%s\n", r[0], r[1])
		}
		tw.Flush()
	}
	if !all && counts[contracts.CoverageComplete] > 0 {
		fmt.Fprintf(w, "\n%d other checks were complete. Show everything with --all.\n", counts[contracts.CoverageComplete])
	}
}
