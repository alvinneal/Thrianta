package discovery

import "github.com/alvinneal/Thrianta/internal/contracts"

func acmeManual() []contracts.ManualEntry {
	key := contracts.Slug("Acme Agent")
	return []contracts.ManualEntry{{ID: contracts.EntityID(contracts.KindAgent, key), IdentityKey: key, Name: "Acme Agent", Kind: contracts.KindAgent,
		Executable: "/home/alice/acme/bin/acme", ConfigPaths: []string{"/home/alice/acme/mcp.json"}, MCPFormat: "mcp_json"}}
}
