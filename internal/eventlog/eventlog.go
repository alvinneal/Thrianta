// Package eventlog writes normalized runtime events (contracts.Event). Phase 1
// defines only the writer; producers (gateways, sensors) arrive in later
// phases.
package eventlog

import (
	"encoding/json"
	"fmt"
	"io"
	"sync"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

// Writer accepts validated events.
type Writer interface {
	Write(contracts.Event) error
}

// JSONLWriter writes one JSON event per line.
type JSONLWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func NewJSONL(w io.Writer) *JSONLWriter { return &JSONLWriter{w: w} }

func (j *JSONLWriter) Write(ev contracts.Event) error {
	if ev.SchemaVersion == "" {
		ev.SchemaVersion = contracts.EventSchemaVersion
	}
	if err := ev.Validate(); err != nil {
		return fmt.Errorf("eventlog: %w", err)
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	_, err = j.w.Write(append(b, '\n'))
	return err
}
