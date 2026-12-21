package cli

import (
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/alvinneal/Thrianta/internal/schema"
)

// cmdSchema shows the data contracts: a list, a readable field table, or
// the JSON Schema document (--json).
func (a *App) cmdSchema(args []string) error {
	fs := a.flags("schema")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	jsonOut := &a.json
	if len(pos) > 1 {
		return usageError{"schema: at most one schema name"}
	}
	if len(pos) == 0 {
		if *jsonOut {
			var list []map[string]string
			for _, d := range schema.All() {
				list = append(list, map[string]string{"name": d.Name, "title": d.Title, "version": d.Version, "description": d.Description})
			}
			return a.printJSON(list)
		}
		tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tVERSION\tDESCRIPTION")
		for _, d := range schema.All() {
			fmt.Fprintf(tw, "%s\tv%s\t%s\n", d.Name, d.Version, d.Description)
		}
		tw.Flush()
		fmt.Fprintln(a.Out, "\nShow one with 'thrianta schema <name>'; add --json for the JSON Schema document.")
		return nil
	}
	d, ok := schema.Find(pos[0])
	if !ok {
		var names []string
		for _, x := range schema.All() {
			names = append(names, x.Name)
		}
		return usageError{fmt.Sprintf("schema: unknown schema %q (one of: %s)", pos[0], strings.Join(names, ", "))}
	}
	if *jsonOut {
		return a.printJSON(schema.JSON(d))
	}
	fmt.Fprintf(a.Out, "%s (schema %s v%s)\n%s\n\n", d.Title, d.Name, d.Version, d.Description)
	tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "FIELD\tTYPE\tREQ\tDESCRIPTION")
	for _, f := range schema.Fields(d) {
		req := ""
		if f.Required {
			req = "yes"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", f.Path, f.Type, req, f.Description)
	}
	return tw.Flush()
}
