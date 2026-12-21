package eventlog

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

func TestWriter(t *testing.T) {
	var buf bytes.Buffer
	w := NewJSONL(&buf)
	ev := contracts.Event{ID: "e1", Time: time.Unix(0, 0).UTC(), Tenant: "local", Actor: "agent:x", Action: "tool.call", Decision: contracts.DecisionNone, Basis: contracts.BasisObserved}
	if err := w.Write(ev); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"schema_version":"1"`) {
		t.Fatal(buf.String())
	}
	ev.Decision = "maybe"
	if w.Write(ev) == nil {
		t.Fatal("invalid decision accepted")
	}
}
