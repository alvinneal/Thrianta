package contracts

import (
	"reflect"
	"testing"
)

// TestNoFreeFormFields enforces the "no field can hold a secret" rule
// structurally: contract types may not contain maps or interface values,
// which are the usual way arbitrary config values (env, headers) leak in.
func TestNoFreeFormFields(t *testing.T) {
	types := []any{Entity{}, Edge{}, Evidence{}, CoverageEntry{}, ChangeEvent{}, Scan{}, Inventory{}, Event{}, Attributes{}, Launcher{}}
	seen := map[reflect.Type]bool{}
	var walk func(path string, tp reflect.Type)
	walk = func(path string, tp reflect.Type) {
		if seen[tp] {
			return
		}
		seen[tp] = true
		switch tp.Kind() {
		case reflect.Map, reflect.Interface:
			t.Errorf("%s: free-form %s field is not allowed in contracts", path, tp.Kind())
		case reflect.Pointer, reflect.Slice, reflect.Array:
			walk(path+"[]", tp.Elem())
		case reflect.Struct:
			if tp.PkgPath() == "time" {
				return
			}
			for i := 0; i < tp.NumField(); i++ {
				f := tp.Field(i)
				walk(path+"."+f.Name, f.Type)
			}
		}
	}
	for _, v := range types {
		tp := reflect.TypeOf(v)
		walk(tp.Name(), tp)
	}
}

func TestStableIDs(t *testing.T) {
	a := EntityID(KindAgent, "claude-code")
	if a != EntityID(KindAgent, "claude-code") || len(a) != 32 {
		t.Fatalf("unstable id %q", a)
	}
	if a == EntityID(KindMCPServer, "claude-code") {
		t.Fatal("kind must be part of the id")
	}
	// separator prevents ambiguity between ("ab","c") and ("a","bc")
	if hash32("ab", "c") == hash32("a", "bc") {
		t.Fatal("ambiguous hash parts")
	}
	e := NewEntity(KindAgent, "x", "X")
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	e.ID = "bogus"
	if e.Validate() == nil {
		t.Fatal("expected id mismatch error")
	}
}

func TestMergeState(t *testing.T) {
	if MergeState(EdgeConfigured, EdgeObserved) != EdgeBoth || MergeState("", EdgeObserved) != EdgeObserved || MergeState(EdgeBoth, EdgeConfigured) != EdgeBoth {
		t.Fatal("merge state")
	}
}
