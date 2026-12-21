package contracts

import "time"

// EventSchemaVersion versions the runtime event schema used from Phase 3 on.
const EventSchemaVersion = "1"

type Decision string

const (
	DecisionAllow Decision = "allow"
	DecisionAsk   Decision = "ask"
	DecisionDeny  Decision = "deny"
	DecisionNone  Decision = "none" // observe-only events
)

func (d Decision) Valid() bool {
	return d == DecisionAllow || d == DecisionAsk || d == DecisionDeny || d == DecisionNone
}

// Event is a normalized runtime event. Defined now so later phases (gateways,
// IBAC, telemetry) share one schema; Phase 1 only provides the writer.
type Event struct {
	SchemaVersion string     `json:"schema_version" doc:"Event schema version."`
	ID            string     `json:"id" doc:"Event ID."`
	Time          time.Time  `json:"time" doc:"Event time (UTC)."`
	Tenant        string     `json:"tenant" doc:"Tenant (always \"local\" in the personal edition)."`
	Workspace     string     `json:"workspace,omitempty" doc:"Managed workspace the event happened in."`
	Agent         string     `json:"agent,omitempty" doc:"Agent entity ID."`
	Actor         string     `json:"actor" doc:"User or component that caused the event."`
	Action        string     `json:"action" doc:"What happened, e.g. \"mcp.tool_call\"."`
	Resource      string     `json:"resource,omitempty" doc:"What it happened to."`
	Decision      Decision   `json:"decision" doc:"Policy decision: allow, ask, deny, none (observe-only)."`
	Evidence      []Evidence `json:"evidence,omitempty" doc:"Facts behind the event."`
	Basis         Basis      `json:"basis" doc:"How the event is known."`
}
