package discovery

import (
	"context"
	"fmt"
	"sort"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/redact"
)

const scannerCred = "credential"

// CredentialScanner records credential-named environment variables of the
// scanning environment (names and value_present only) and links them to
// agents that document them. Credential files and credentials inside agent
// configs are reported by the config scanner.
type CredentialScanner struct{}

func (CredentialScanner) Name() string { return scannerCred }

func (CredentialScanner) Scan(_ context.Context, in *Input, _ *Result) (*Result, error) {
	b := newBuilder()
	documented := map[string][]string{} // env var -> agent entity ids
	for _, e := range in.Registry.Entries {
		for _, v := range e.EnvCredentials {
			documented[v] = append(documented[v], AgentEntityID(e))
		}
	}
	names := make([]string, 0, len(in.Env))
	for k := range in.Env {
		names = append(names, k)
	}
	sort.Strings(names)
	n := 0
	for _, name := range names {
		_, doc := documented[name]
		if !doc && !redact.IsStrongSecretName(name) {
			continue
		}
		n++
		cred := EnvCredential(in, name)
		cred.Evidence = []contracts.Evidence{{Scanner: scannerCred, Fact: "variable is set in the scanning environment (value not read into the inventory)", Basis: contracts.BasisObserved, Ref: contracts.Ref{Key: "env:" + name}}}
		b.entity(cred)
		for _, aid := range documented[name] {
			b.edge(aid, contracts.RelUses, cred.ID, contracts.EdgeConfigured, contracts.Evidence{Scanner: scannerCred, Fact: "agent documents this variable as a credential", Basis: contracts.BasisInferred, Ref: contracts.Ref{Key: "env:" + name}})
		}
	}
	b.cover(scannerCred, "environment", contracts.CoveragePartial,
		fmt.Sprintf("%d credential-named variables found in the scanning user's environment; agents started elsewhere (services, other shells, IDEs) may have different environments", n))
	b.cover(scannerCred, "os-credential-stores", contracts.CoverageUnavailable, "OS credential stores (macOS Keychain, Secret Service, Windows Credential Manager) are not inspected")
	return b.result(), nil
}
