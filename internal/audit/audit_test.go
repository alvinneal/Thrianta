package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type memHeads struct {
	n uint64
	h string
}

func (m *memHeads) AuditHead() (uint64, string, error) { return m.n, m.h, nil }
func (m *memHeads) SetAuditHead(n uint64, h string) error {
	m.n, m.h = n, h
	return nil
}

func newLog(t *testing.T) (string, *memHeads) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	heads := &memHeads{}
	l, err := Open(p, heads)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err := l.Append("user:test", TypeChange, map[string]any{"i": i, "name": "x"}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	return p, heads
}

func TestAppendVerify(t *testing.T) {
	p, heads := newLog(t)
	res := VerifyWithHead(p, heads)
	if !res.OK || res.Records != 5 {
		t.Fatalf("%+v", res)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(p)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", st.Mode().Perm())
		}
	}
	// reopen continues the chain
	l, err := Open(p, heads)
	if err != nil {
		t.Fatal(err)
	}
	r, err := l.Append("user:test", TypeScanStarted, map[string]string{"scan": "s1"})
	if err != nil || r.Seq != 6 {
		t.Fatalf("%v %d", err, r.Seq)
	}
	l.Close()
	if res := VerifyWithHead(p, heads); !res.OK || res.Records != 6 {
		t.Fatalf("%+v", res)
	}
}

func TestTamperDetected(t *testing.T) {
	cases := map[string]func([]byte) []byte{
		"edit payload": func(b []byte) []byte { return bytes.Replace(b, []byte(`"i":2`), []byte(`"i":9`), 1) },
		"delete line": func(b []byte) []byte {
			lines := bytes.SplitAfter(b, []byte("\n"))
			return bytes.Join(append(lines[:1:1], lines[2:]...), nil)
		},
		"reorder": func(b []byte) []byte {
			lines := bytes.SplitAfter(b, []byte("\n"))
			lines[1], lines[2] = lines[2], lines[1]
			return bytes.Join(lines, nil)
		},
		"truncate tail": func(b []byte) []byte {
			lines := bytes.SplitAfter(b, []byte("\n"))
			return bytes.Join(lines[:3], nil)
		},
		"partial line": func(b []byte) []byte { return b[:len(b)-10] },
		"change actor": func(b []byte) []byte { return bytes.Replace(b, []byte(`user:test`), []byte(`user:evil`), 1) },
		"extra field":  func(b []byte) []byte { return bytes.Replace(b, []byte(`{"v":1`), []byte(`{"x":1,"v":1`), 1) },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			p, heads := newLog(t)
			b, _ := os.ReadFile(p)
			if err := os.WriteFile(p, mut(b), 0o600); err != nil {
				t.Fatal(err)
			}
			if res := VerifyWithHead(p, heads); res.OK {
				t.Fatalf("tamper %q not detected", name)
			}
			if _, err := Open(p, heads); err == nil {
				t.Fatalf("Open accepted tampered log (%s)", name)
			}
		})
	}
}

func TestFullRewriteDetectedByHead(t *testing.T) {
	p, heads := newLog(t)
	// attacker rewrites a consistent shorter chain from scratch
	os.Remove(p)
	l, err := Open(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	l.Append("user:evil", TypeChange, map[string]int{"i": 0})
	l.Close()
	res := VerifyWithHead(p, heads)
	if res.OK || !strings.Contains(res.Error, "mismatch") {
		t.Fatalf("%+v", res)
	}
}

func TestEmptyLog(t *testing.T) {
	p := filepath.Join(t.TempDir(), "none.jsonl")
	if res := VerifyWithHead(p, &memHeads{}); !res.OK {
		t.Fatalf("%+v", res)
	}
}
