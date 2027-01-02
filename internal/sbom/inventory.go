package sbom

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
)

// ReadInventory reads the MCP servers from a Thrianta inventory
// ("thrianta inventory export").
func ReadInventory(r io.Reader) ([]Server, error) {
	var inv struct {
		SchemaVersion string `json:"schema_version"`
		Entities      []struct {
			ID, Kind, Name, Version, Path string
			Attributes                    struct {
				Command, Cwd, URL, Scope string
				Args                     []string
				ProjectPath              string `json:"project_path"`
			}
		}
		Edges []struct{ From, To string }
	}
	if err := json.NewDecoder(io.LimitReader(r, 256<<20)).Decode(&inv); err != nil {
		return nil, fmt.Errorf("not a Thrianta inventory: %w", err)
	}
	if inv.SchemaVersion != "1" {
		return nil, errors.New("not a Thrianta inventory, or a version this tool does not know")
	}
	agent := map[string]string{}
	folder, lasting := map[string]string{}, map[string]string{} // of extensions
	for _, e := range inv.Entities {
		if e.Kind == "agent" || e.Kind == "extension" {
			agent[e.ID] = e.Name
		}
		if e.Kind == "extension" && path.IsAbs(e.Path) {
			folder[e.ID] = e.Path
			// Each version has a folder of its own: publisher.name-1.2.3-platform.
			lasting[e.ID] = e.Path
			if e.Version != "" {
				lasting[e.ID], _, _ = strings.Cut(e.Path, "-"+e.Version)
			}
		}
	}
	users, from := map[string][]string{}, map[string]string{}
	for _, e := range inv.Edges {
		if folder[e.From] != "" {
			from[e.To] = e.From
		}
		if n := agent[e.From]; n != "" {
			users[e.To] = append(users[e.To], n)
		}
	}
	var out []Server
	for _, e := range inv.Entities {
		if e.Kind != "mcp_server" {
			continue
		}
		a := e.Attributes
		v := Server{ID: e.ID, Name: e.Name, Agents: uniq(users[e.ID]), Command: a.Command, Args: a.Args, Cwd: a.Cwd, URL: a.URL}
		if v.Cwd == "" {
			v.Cwd = a.ProjectPath // agents start project servers there
		}
		if x := from[e.ID]; x != "" && a.Scope == "extension" && a.Command == "" && a.URL == "" {
			v.Extension = folder[x]
			// An update must not make it another server.
			sum := sha256.Sum256(fmt.Appendf(nil, "extension %q %q", lasting[x], e.Name))
			v.ID = hex.EncodeToString(sum[:16])
		}
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
