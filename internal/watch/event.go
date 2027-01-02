// Package watch reads the event log of the sandbox and warns about things an
// agent should not do. It only advises: it blocks nothing and allows nothing.
//
// Everything in an event except its source, class and process ids is chosen
// by the agent, so all state is limited in size and text is quoted for display.
package watch

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
)

// maxLine is above the largest message of the sandbox daemon (1 MiB).
const maxLine = 2 << 20

// text is a path or an argument: {"text": …}, or {"b64": …} if not UTF-8.
type text string

func (t *text) UnmarshalJSON(b []byte) error {
	var v struct {
		Text *string `json:"text"`
		B64  []byte  `json:"b64"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	if v.Text != nil {
		*t = text(*v.Text)
	} else {
		*t = text(v.B64)
	}
	return nil
}

// event has the fields of an event that the rules use. The format is defined
// in sandbox/crates/thrianta-common/src/event.rs.
type event struct {
	V       int    `json:"v"`
	Seq     uint64 `json:"seq"`
	TimeNS  uint64 `json:"ts_ns"`
	Sandbox string `json:"sandbox_id"`
	Source  string `json:"source"`
	Class   string `json:"class"`
	Proc    *struct {
		PID   uint32 `json:"tgid"`
		PPID  uint32 `json:"ppid"`
		Exe   text   `json:"exe"`
		Argv  []text `json:"argv"`
		Start uint64 `json:"start_time"`
	} `json:"proc"`
	Target struct {
		File *struct {
			Path  text   `json:"path"`
			Other text   `json:"other_path"`
			Xattr *text  `json:"xattr"`
			Mode  uint32 `json:"mode"`
		} `json:"file"`
		Net *struct {
			Host  text            `json:"host"`
			IP    netip.Addr      `json:"ip"`
			Port  uint16          `json:"port"`
			Ended json.RawMessage `json:"ended"` // a second event, when the connection is over
		} `json:"net"`
		Other *struct {
			Detail text `json:"detail"`
		} `json:"other"`
	} `json:"target"`
	Decision string `json:"decision"`
	Flags    uint32 `json:"flags"`
}

// flagExecCheck marks a check before an exec, which is no proof that it ran.
const flagExecCheck = 1 << 5

// Read warns about the events in r, one JSON object per line: the output of
// "thrianta-sandbox events", or records of its audit log.
func Read(r io.Reader, warn func(Warning)) error {
	d := detector{warn: warn, boxes: map[string]*box{}}
	in := bufio.NewScanner(r)
	in.Buffer(nil, maxLine)
	bad, n := 0, 0
	for in.Scan() {
		if len(in.Bytes()) == 0 {
			continue
		}
		var rec struct {
			event
			Event *event `json:"event"` // in the audit log
		}
		n++
		err := json.Unmarshal(in.Bytes(), &rec)
		e := &rec.event
		if rec.Event != nil {
			e = rec.Event
		}
		if err != nil || e.Class == "" {
			bad++
			continue
		}
		if e.V != 1 {
			return fmt.Errorf("event format %d is not known to this version of thrianta", e.V)
		}
		d.event(e)
	}
	if err := in.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			err = errors.New("a line is too long to be an event")
		}
		return fmt.Errorf("reading stopped, later events were not checked: %w", err)
	}
	if bad > 0 {
		return fmt.Errorf("%d of %d lines are not events, so warnings can be missing", bad, n)
	}
	return nil
}
