package supplychain

import (
	"context"
	"testing"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

func TestStubs(t *testing.T) {
	p, ok := FromLauncher(&contracts.Launcher{Kind: "uvx", Package: "mcp-server-git", Version: "0.6.2"})
	if !ok || p.Ecosystem != "pypi" {
		t.Fatal(p)
	}
	if _, ok := FromLauncher(nil); ok {
		t.Fatal("nil launcher")
	}
	var n Noop
	if _, err := n.Check(context.Background(), p); err != ErrNotImplemented {
		t.Fatal(err)
	}
	if _, err := n.Lookup(context.Background(), p); err != ErrNotImplemented {
		t.Fatal(err)
	}
}
