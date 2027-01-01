package contracts

import "fmt"

// ValidationError reports a contract violation.
type ValidationError struct{ Field, Msg string }

func (e *ValidationError) Error() string { return fmt.Sprintf("invalid %s: %s", e.Field, e.Msg) }

func (e *Entity) Validate() error {
	if !e.Kind.Valid() {
		return &ValidationError{"kind", fmt.Sprintf("unknown kind %q", e.Kind)}
	}
	if e.IdentityKey == "" {
		return &ValidationError{"identity_key", "empty"}
	}
	if e.ID != EntityID(e.Kind, e.IdentityKey) {
		return &ValidationError{"id", "does not match kind + identity_key"}
	}
	if e.Origin != OriginDetected && e.Origin != OriginManual {
		return &ValidationError{"origin", fmt.Sprintf("unknown origin %q", e.Origin)}
	}
	for _, ev := range e.Evidence {
		if !ev.Basis.Valid() {
			return &ValidationError{"evidence.basis", fmt.Sprintf("unknown basis %q", ev.Basis)}
		}
	}
	return nil
}

func (ev *Event) Validate() error {
	if ev.ID == "" || ev.Time.IsZero() || ev.Actor == "" || ev.Action == "" {
		return &ValidationError{"event", "id, time, actor and action are required"}
	}
	if !ev.Decision.Valid() {
		return &ValidationError{"decision", fmt.Sprintf("unknown decision %q", ev.Decision)}
	}
	if !ev.Basis.Valid() {
		return &ValidationError{"basis", fmt.Sprintf("unknown basis %q", ev.Basis)}
	}
	return nil
}
