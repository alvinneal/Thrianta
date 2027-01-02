package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestShared(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.jsonl")
	if l, err := ReadShared(path); err != nil || len(l) != 0 {
		t.Fatal(l, err)
	}
	add := func() string {
		t.Helper()
		changed, err := AppendShared(path, "a", "t", map[string]int{"n": 1})
		if err != nil {
			t.Fatal(err)
		}
		return changed
	}
	var wg sync.WaitGroup
	for range 40 {
		wg.Go(func() {
			if s, err := AppendShared(path, "a", "t", 1); s != "" || err != nil {
				t.Error(s, err)
			}
		})
	}
	wg.Wait()
	if l, err := ReadShared(path); err != nil || len(l) != 40 {
		t.Fatal(len(l), err)
	}

	read := func(f string) []byte { b, _ := os.ReadFile(f); return b }
	log, head := read(path), read(path+".head")
	lines := bytes.SplitAfter(log, []byte("\n"))
	most := bytes.Join(lines[:39], nil)
	// The record is there and the head is not: a program was stopped in between.
	add()
	os.WriteFile(path+".head", head, 0o600)
	if _, err := ReadShared(path); err != nil {
		t.Error(err)
	}
	if s := add(); s != "" {
		t.Error(s)
	}
	if l, err := ReadShared(path); err != nil || len(l) != 42 {
		t.Error(len(l), err)
	}

	// Another log of the same length, with hashes that are right.
	other := filepath.Join(t.TempDir(), "y.jsonl")
	for range 40 {
		AppendShared(other, "a", "t", 2)
	}

	for name, x := range map[string]struct{ log, head []byte }{
		"last record removed": {most, head},
		"cut in a record":     {log[:len(log)-9], head},
		"last one changed":    {append(bytes.Clone(most), bytes.Replace(lines[39], []byte(`"a"`), []byte(`"b"`), 1)...), head},
		"line break removed":  {log[:len(log)-1], head},
		"replaced":            {read(other), head},
		"emptied":             {nil, head},
		"head emptied":        {log, nil},
		"head changed":        {log, []byte("1 x")},
		"head has more":       {log, append(bytes.Clone(head), 'x')},
		"head is another":     {log, bytes.Replace(head, []byte("40 "), []byte("39 "), 1)},
	} {
		os.WriteFile(path, x.log, 0o600)
		os.WriteFile(path+".head", x.head, 0o600)
		if _, err := ReadShared(path); err == nil {
			t.Error(name, "not seen when reading")
		}
		if s := add(); s == "" {
			t.Error(name, "not seen when writing")
		}
		l, err := ReadShared(path)
		if err != nil || len(l) != 2 || l[0].Type != TypeRestarted || !strings.Contains(string(l[0].Payload), `"file":`) {
			t.Error(name, l, err)
		}
		if s := add(); s != "" { // said once
			t.Error(name, s)
		}
	}
	aside, _ := filepath.Glob(filepath.Join(filepath.Dir(path), "x-*.jsonl"))
	if len(aside) != 10 {
		t.Error(aside)
	}
	os.Remove(path)
	if s := add(); s == "" {
		t.Error("deleted")
	}

	// A change in the middle is found when reading.
	for range 5 {
		add()
	}
	b := read(path)
	os.WriteFile(path, bytes.Replace(b, []byte(`{"n":1}`), []byte(`{"n":2}`), 1), 0o600)
	var broken *ChainError
	if l, err := ReadShared(path); !errors.As(err, &broken) || len(l) != 1 {
		t.Error(len(l), err)
	}
	os.WriteFile(path, b, 0o600)

	// Full.
	defer func(old int64) { maxShared = old }(maxShared)
	maxShared = 100
	if s := add(); s != "" {
		t.Error(s)
	}
	if l, err := ReadShared(path); err != nil || len(l) != 2 || l[0].Type != TypeContinued {
		t.Error(l, err)
	}
	if _, err := AppendShared(path, "a", "t", strings.Repeat("x", maxLine)); err == nil {
		t.Error("too long")
	}
	if _, err := ReadShared(path); err != nil {
		t.Error(err)
	}
}
