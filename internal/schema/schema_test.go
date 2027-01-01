package schema

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/testfixture"
)

var update = flag.Bool("update", false, "regenerate docs/schema and docs/SCHEMA.md")

// TestPublishedSchemasAreCurrent keeps docs/schema/*.json and docs/SCHEMA.md
// in sync with the Go types. Regenerate with: go test ./internal/schema -update
func TestPublishedSchemasAreCurrent(t *testing.T) {
	root := testfixture.RepoRoot(t)
	files := map[string][]byte{}
	var md bytes.Buffer
	md.WriteString("# Thrianta data contracts\n\nGenerated from the Go types by `go test ./internal/schema -update`; do not edit by hand. The same content is available from the CLI: `thrianta schema` lists the schemas, `thrianta schema <name>` shows the fields and `thrianta schema <name> --json` prints the JSON Schema (draft 2020-12). Machine-readable copies are in [docs/schema/](schema/).\n\nNo field can hold a secret value: credentials appear only as names, locations and `value_present`, and every string that comes from a config file or command line is redacted before it reaches these structures.\n")
	for _, d := range All() {
		b, err := json.MarshalIndent(JSON(d), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		files[filepath.Join("docs", "schema", d.Name+".json")] = append(b, '\n')
		fmt.Fprintf(&md, "\n## %s (`%s`, v%s)\n\n%s\n\n| Field | Type | Required | Description |\n|---|---|---|---|\n", d.Title, d.Name, d.Version, d.Description)
		for _, f := range Fields(d) {
			req := ""
			if f.Required {
				req = "yes"
			}
			fmt.Fprintf(&md, "| `%s` | %s | %s | %s |\n", f.Path, f.Type, req, strings.ReplaceAll(f.Description, "|", "\\|"))
		}
	}
	files[filepath.Join("docs", "SCHEMA.md")] = md.Bytes()
	for rel, want := range files {
		p := filepath.Join(root, rel)
		if *update {
			os.MkdirAll(filepath.Dir(p), 0o755)
			if err := os.WriteFile(p, want, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s is out of date; run 'go test ./internal/schema -update'", rel)
		}
	}
}

// Every field of every contract is documented, so the schema view is
// complete; an undocumented new field fails here.
func TestEveryFieldDocumented(t *testing.T) {
	for _, d := range All() {
		for _, f := range Fields(d) {
			if f.Description == "" {
				t.Errorf("%s: field %s has no doc tag", d.Name, f.Path)
			}
		}
	}
}

// A real export validates against the published shape: every emitted key
// is declared and every required key is present.
func TestExportMatchesSchema(t *testing.T) {
	inv := contracts.Inventory{SchemaVersion: contracts.SchemaVersion, Entities: []contracts.Entity{func() contracts.Entity {
		e := contracts.NewEntity(contracts.KindMCPServer, "k", "n")
		e.Attributes.Launcher = &contracts.Launcher{Kind: "npx", PinKind: "none"}
		e.Attributes.ValuePresent = contracts.BoolPtr(true)
		e.Evidence = []contracts.Evidence{{Scanner: "config", Fact: "f", Basis: contracts.BasisObserved}}
		return e
	}()}, Edges: []contracts.Edge{}, Coverage: []contracts.CoverageEntry{{Scanner: "s", Scope: "x", Status: contracts.CoveragePartial}}}
	raw, _ := json.Marshal(inv)
	var v any
	json.Unmarshal(raw, &v)
	d, _ := Find("inventory")
	s := JSON(d)
	if errs := validate(v, s, s, "$"); len(errs) > 0 {
		t.Fatal(strings.Join(errs, "\n"))
	}
}

// validate is a minimal checker for the subset of JSON Schema we emit.
func validate(v any, s, root map[string]any, at string) []string {
	if ref, ok := s["$ref"].(string); ok {
		return validate(v, root["$defs"].(map[string]any)[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any), root, at)
	}
	if all, ok := s["allOf"].([]any); ok {
		return validate(v, all[0].(map[string]any), root, at)
	}
	var errs []string
	switch s["type"] {
	case "object":
		m, ok := v.(map[string]any)
		if !ok {
			return []string{at + ": not an object"}
		}
		props, _ := s["properties"].(map[string]any)
		if props != nil {
			for k, x := range m {
				ps, ok := props[k]
				if !ok {
					errs = append(errs, at+"."+k+": not in schema")
					continue
				}
				errs = append(errs, validate(x, ps.(map[string]any), root, at+"."+k)...)
			}
		}
		if req, ok := s["required"].([]string); ok {
			for _, r := range req {
				if _, ok := m[r]; !ok {
					errs = append(errs, at+"."+r+": required")
				}
			}
		}
	case "array":
		arr, ok := v.([]any)
		if !ok {
			return []string{at + ": not an array"}
		}
		for i, x := range arr {
			errs = append(errs, validate(x, s["items"].(map[string]any), root, fmt.Sprintf("%s[%d]", at, i))...)
		}
	case "string":
		str, ok := v.(string)
		if !ok {
			return []string{at + ": not a string"}
		}
		if enum, ok := s["enum"].([]string); ok && !contains(enum, str) {
			errs = append(errs, fmt.Sprintf("%s: %q not in enum", at, str))
		}
	case "boolean":
		if reflect.TypeOf(v).Kind() != reflect.Bool {
			errs = append(errs, at+": not a boolean")
		}
	}
	return errs
}

func contains(s []string, x string) bool {
	for _, y := range s {
		if y == x {
			return true
		}
	}
	return false
}

// Real scan output (the cross-platform goldens) conforms to the published
// entity, edge and coverage schemas.
func TestScanOutputMatchesSchemas(t *testing.T) {
	root := testfixture.RepoRoot(t)
	for _, osName := range []string{"linux", "darwin", "windows"} {
		raw, err := os.ReadFile(filepath.Join(root, "testdata", "golden", osName, "full.json"))
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string][]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		n := 0
		for key, name := range map[string]string{"entities": "entity", "edges": "edge", "coverage": "coverage"} {
			d, _ := Find(name)
			s := JSON(d)
			for i, v := range doc[key] {
				n++
				if errs := validate(v, s, s, fmt.Sprintf("%s.%s[%d]", osName, key, i)); len(errs) > 0 {
					t.Error(strings.Join(errs, "\n"))
				}
			}
		}
		if n < 50 {
			t.Fatalf("%s: only %d items validated", osName, n)
		}
	}
}

func TestValidatorRejects(t *testing.T) {
	d, _ := Find("entity")
	s := JSON(d)
	bad := []string{
		`{"id":"x","kind":"agent","identity_key":"k","name":"n","status":"bogus","origin":"detected","attributes":{},"evidence":[]}`,
		`{"id":"x","kind":"agent","identity_key":"k","name":"n","status":"present","origin":"detected","attributes":{"secret_value":"x"},"evidence":[]}`,
		`{"id":"x","kind":"agent","name":"n","status":"present","origin":"detected","attributes":{},"evidence":[]}`,
	}
	for _, b := range bad {
		var v any
		json.Unmarshal([]byte(b), &v)
		if errs := validate(v, s, s, "$"); len(errs) == 0 {
			t.Errorf("accepted invalid entity %s", b)
		}
	}
}
