// Package supplychain holds the supply-chain interfaces. Phase 1 only
// computes hashes and flags unpinned launchers (in discovery); provenance
// and vulnerability lookups arrive in Phase 2. The implementations here are
// stubs that make no network calls.
package supplychain

import (
	"context"
	"errors"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

// ErrNotImplemented is returned by the Phase 1 stubs.
var ErrNotImplemented = errors.New("supply chain lookups are not implemented in this phase")

// Package identifies a package or image a launcher pulls.
type Package struct {
	Ecosystem string // npm | pypi | oci
	Name      string
	Version   string // version, tag or digest; empty when unpinned
}

// FromLauncher maps a discovered launcher to a package reference.
func FromLauncher(l *contracts.Launcher) (Package, bool) {
	if l == nil || l.Package == "" {
		return Package{}, false
	}
	eco := map[string]string{"npx": "npm", "bunx": "npm", "pnpx": "npm", "pnpm dlx": "npm", "yarn dlx": "npm", "npm exec": "npm", "bun x": "npm",
		"uvx": "pypi", "pipx": "pypi", "docker": "oci", "podman": "oci", "nerdctl": "oci"}[l.Kind]
	if eco == "" {
		return Package{}, false
	}
	return Package{Ecosystem: eco, Name: l.Package, Version: l.Version}, true
}

// Provenance is the result of a provenance check (Phase 2).
type Provenance struct {
	Verified bool
	Source   string
	Basis    contracts.Basis
}

// ProvenanceChecker verifies where a package or binary came from.
type ProvenanceChecker interface {
	Check(ctx context.Context, p Package) (Provenance, error)
}

// Vuln is a known vulnerability affecting a package (Phase 2).
type Vuln struct {
	ID       string
	Summary  string
	Severity string
}

// VulnSource looks up known vulnerabilities (e.g. OSV in Phase 2).
type VulnSource interface {
	Lookup(ctx context.Context, p Package) ([]Vuln, error)
}

// Noop implements both interfaces without any network access.
type Noop struct{}

func (Noop) Check(context.Context, Package) (Provenance, error) {
	return Provenance{}, ErrNotImplemented
}
func (Noop) Lookup(context.Context, Package) ([]Vuln, error) { return nil, ErrNotImplemented }

var (
	_ ProvenanceChecker = Noop{}
	_ VulnSource        = Noop{}
)
