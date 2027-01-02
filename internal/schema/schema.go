// Package schema generates JSON Schema (draft 2020-12) documents for every
// data contract Thrianta reads or writes, straight from the Go types, so the
// published schemas cannot drift from the code. Field descriptions come from
// the `doc` struct tags on the contract types.
package schema

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/alvinneal/Thrianta/internal/audit"
	"github.com/alvinneal/Thrianta/internal/contracts"
)

// Doc describes one published schema.
type Doc struct {
	Name        string
	Title       string
	Description string
	Version     string
	Type        reflect.Type
}

// All lists the published schemas in display order.
func All() []Doc {
	return []Doc{
		{"inventory", "Inventory export", "The document 'thrianta inventory export' writes: every entity, edge and coverage entry of the latest scan.", contracts.SchemaVersion, reflect.TypeOf(contracts.Inventory{})},
		{"entity", "Entity", "One discovered or registered thing: agent, MCP server, executable, extension, integration, credential reference or config file.", contracts.SchemaVersion, reflect.TypeOf(contracts.Entity{})},
		{"edge", "Edge", "A relationship between two entities, configured (from a config file), observed (from the process table) or both.", contracts.SchemaVersion, reflect.TypeOf(contracts.Edge{})},
		{"coverage", "Coverage entry", "What a scanner could and could not inspect. Gaps are reported, never hidden.", contracts.SchemaVersion, reflect.TypeOf(contracts.CoverageEntry{})},
		{"change", "Change event", "A difference between two consecutive scans ('thrianta changes').", contracts.SchemaVersion, reflect.TypeOf(contracts.ChangeEvent{})},
		{"scan", "Scan", "Metadata of one scan run.", contracts.SchemaVersion, reflect.TypeOf(contracts.Scan{})},
		{"manual-entry", "Manual entry", "A hand-registered entity ('thrianta inventory add'). Survives rescans.", contracts.SchemaVersion, reflect.TypeOf(contracts.ManualEntry{})},
		{"annotation", "Annotation", "User tags, notes and disabled flag attached to a detected entity.", contracts.SchemaVersion, reflect.TypeOf(contracts.Annotation{})},
		{"audit-record", "Audit record", "One line of audit.jsonl or actions.jsonl: an append-only, SHA-256 hash-chained record. hash = sha256 of the canonical JSON of the record with hash empty; prev_hash links to the previous record.", fmt.Sprint(audit.RecordVersion), reflect.TypeOf(audit.Record{})},
		{"event", "Runtime event", "Normalized runtime event shared by later phases (gateways, policy, telemetry). Phase 1 defines it and provides a writer only.", contracts.EventSchemaVersion, reflect.TypeOf(contracts.Event{})},
	}
}

// Find returns the schema with the given name.
func Find(name string) (Doc, bool) {
	for _, d := range All() {
		if d.Name == name {
			return d, true
		}
	}
	return Doc{}, false
}

// enums lists the allowed values of the named string types.
var enums = map[reflect.Type][]string{
	reflect.TypeOf(contracts.Kind("")): {string(contracts.KindAgent), string(contracts.KindMCPServer), string(contracts.KindTool), string(contracts.KindExecutable),
		string(contracts.KindExtension), string(contracts.KindIntegration), string(contracts.KindCredentialRef), string(contracts.KindConfigSource)},
	reflect.TypeOf(contracts.Status("")): {string(contracts.StatusPresent), string(contracts.StatusRunning), string(contracts.StatusDisabled), string(contracts.StatusMissing)},
	reflect.TypeOf(contracts.Origin("")): {string(contracts.OriginDetected), string(contracts.OriginManual)},
	reflect.TypeOf(contracts.InstallOrigin("")): {string(contracts.InstallSystemPackage), string(contracts.InstallNPM), string(contracts.InstallPip), string(contracts.InstallCargo),
		string(contracts.InstallBrew), string(contracts.InstallVendorInstaller), string(contracts.InstallManual), string(contracts.InstallUnknown)},
	reflect.TypeOf(contracts.Basis("")):          {string(contracts.BasisObserved), string(contracts.BasisInferred), string(contracts.BasisDeclared)},
	reflect.TypeOf(contracts.Relation("")):       {string(contracts.RelConfigures), string(contracts.RelLaunches), string(contracts.RelExposes), string(contracts.RelUses), string(contracts.RelConnectsTo)},
	reflect.TypeOf(contracts.EdgeState("")):      {string(contracts.EdgeConfigured), string(contracts.EdgeObserved), string(contracts.EdgeBoth)},
	reflect.TypeOf(contracts.CoverageStatus("")): {string(contracts.CoverageComplete), string(contracts.CoveragePartial), string(contracts.CoverageUnavailable)},
	reflect.TypeOf(contracts.ChangeType("")):     {string(contracts.ChangeAdded), string(contracts.ChangeRemoved), string(contracts.ChangeChanged)},
	reflect.TypeOf(contracts.Decision("")):       {string(contracts.DecisionAllow), string(contracts.DecisionAsk), string(contracts.DecisionDeny), string(contracts.DecisionNone)},
}

var (
	timeType = reflect.TypeOf(time.Time{})
	rawType  = reflect.TypeOf(json.RawMessage{})
)

// JSON returns the JSON Schema document for d.
func JSON(d Doc) map[string]any {
	g := &gen{defs: map[string]any{}}
	root := g.object(d.Type)
	root["$schema"] = "https://json-schema.org/draft/2020-12/schema"
	root["$id"] = "https://github.com/alvinneal/Thrianta/schema/" + d.Name + ".v" + d.Version + ".json"
	root["title"] = d.Title
	root["description"] = d.Description
	root["x-schema-version"] = d.Version
	if len(g.defs) > 0 {
		root["$defs"] = g.defs
	}
	return root
}

type gen struct{ defs map[string]any }

func (g *gen) typ(t reflect.Type) map[string]any {
	if vals, ok := enums[t]; ok {
		return map[string]any{"type": "string", "enum": vals}
	}
	switch t {
	case timeType:
		return map[string]any{"type": "string", "format": "date-time"}
	case rawType:
		return map[string]any{"description": "Type-specific JSON payload (see the record type)."}
	}
	switch t.Kind() {
	case reflect.Pointer:
		return g.typ(t.Elem())
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return map[string]any{"type": "integer"}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": "integer", "minimum": 0}
	case reflect.Float32, reflect.Float64:
		return map[string]any{"type": "number"}
	case reflect.Slice, reflect.Array:
		return map[string]any{"type": "array", "items": g.typ(t.Elem())}
	case reflect.Map:
		return map[string]any{"type": "object", "additionalProperties": g.typ(t.Elem())}
	case reflect.Struct:
		name := t.Name()
		if _, ok := g.defs[name]; !ok {
			g.defs[name] = nil // reserve against recursion
			g.defs[name] = g.object(t)
		}
		return map[string]any{"$ref": "#/$defs/" + name}
	}
	panic("schema: unsupported type " + t.String())
}

func (g *gen) object(t reflect.Type) map[string]any {
	props := map[string]any{}
	var required []string
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if !f.IsExported() || tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if name == "" {
			name = f.Name
		}
		p := g.typ(f.Type)
		if d := f.Tag.Get("doc"); d != "" {
			if _, isRef := p["$ref"]; isRef {
				p = map[string]any{"allOf": []any{p}, "description": d}
			} else {
				p["description"] = d
			}
		}
		props[name] = p
		if !strings.Contains(opts, "omitempty") && !strings.Contains(opts, "omitzero") {
			required = append(required, name)
		}
	}
	sort.Strings(required)
	o := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		o["required"] = required
	}
	return o
}
