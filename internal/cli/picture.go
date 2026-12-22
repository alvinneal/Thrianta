package cli

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/inventory"
	"github.com/alvinneal/Thrianta/internal/store"
)

//go:embed picture.html
var pictureHTML string

// picture is everything the page knows. It holds names and plain words only:
// paths, commands, URLs and config details stay in the database.
type picture struct {
	When    time.Time       `json:"when"`
	First   bool            `json:"first"` // baseline scan: nothing to compare with
	Agents  []pictureAgent  `json:"agents"`
	Things  []pictureThing  `json:"things"`
	Changes []pictureChange `json:"changes"`
}

type pictureAgent struct {
	Name    string `json:"name"`
	Running bool   `json:"running"`
	Reach   []int  `json:"reach"` // indexes into Things
}

type pictureThing struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type pictureChange struct {
	Text  string `json:"text"`
	Agent int    `json:"agent"` // index into Agents, -1 when it belongs to none
}

func kindWords(k contracts.Kind) string {
	switch k {
	case contracts.KindAgent:
		return "an AI agent"
	case contracts.KindMCPServer:
		return "a plug-in"
	case contracts.KindExtension:
		return "an editor extension"
	case contracts.KindIntegration:
		return "a service"
	case contracts.KindCredentialRef:
		return "a login or key"
	case contracts.KindConfigSource:
		return "a settings file"
	}
	return "a program"
}

// plainName drops characters that could make a name read differently than it
// is; names come from files other software controls.
func plainName(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || unsafeRune(r) {
			return -1
		}
		return r
	}, s)
}

func buildPicture(inv contracts.Inventory, changes []contracts.ChangeEvent) picture {
	p := picture{Agents: []pictureAgent{}, Things: []pictureThing{}, Changes: []pictureChange{}}
	v := newView(inv)
	var agents []contracts.Entity
	for _, e := range inv.Entities {
		if isAgentLike(e) && e.Status != contracts.StatusMissing {
			agents = append(agents, e)
		}
	}
	// Oldest first, so a new agent does not move the others in the picture.
	sort.SliceStable(agents, func(i, j int) bool {
		if !agents[i].FirstSeen.Equal(agents[j].FirstSeen) {
			return agents[i].FirstSeen.Before(agents[j].FirstSeen)
		}
		return agents[i].ID < agents[j].ID
	})

	owner := map[string]int{} // entity ID -> the agent it belongs to
	for i, a := range agents {
		owner[a.ID] = i
	}
	thing := map[string]int{}
	for i, a := range agents {
		pa := pictureAgent{Name: plainName(a.Name), Running: a.Status == contracts.StatusRunning, Reach: []int{}}
		seen := map[string]bool{a.ID: true}
		for queue := []string{a.ID}; len(queue) > 0; queue = queue[1:] {
			for _, ed := range v.out[queue[0]] {
				e, ok := v.byID[ed.To]
				if !ok || seen[e.ID] || e.Kind == contracts.KindAgent || isAgentLike(e) {
					continue
				}
				seen[e.ID] = true
				if _, ok := thing[e.ID]; !ok {
					thing[e.ID] = len(p.Things)
					p.Things = append(p.Things, pictureThing{plainName(e.Name), kindWords(e.Kind)})
				}
				pa.Reach = append(pa.Reach, thing[e.ID])
				if _, ok := owner[e.ID]; !ok {
					owner[e.ID] = i
				}
				// A program such as node starts many unrelated things.
				if e.Kind != contracts.KindExecutable {
					queue = append(queue, e.ID)
				}
			}
		}
		for _, ed := range v.in[a.ID] { // its settings files and its own program
			if _, ok := owner[ed.From]; !ok && v.byID[ed.From].Kind != contracts.KindAgent {
				owner[ed.From] = i
			}
		}
		p.Agents = append(p.Agents, pa)
	}
	p.Changes = pictureChanges(inv, changes, owner)
	return p
}

// pictureChanges folds a scan's changes into one plain sentence per thing.
func pictureChanges(inv contracts.Inventory, changes []contracts.ChangeEvent, owner map[string]int) []pictureChange {
	edges := map[string]contracts.Edge{}
	for _, e := range inv.Edges {
		edges[e.ID] = e
	}
	whole := map[string]bool{} // things that appeared or went away
	var gone []string
	for _, c := range changes {
		if c.Field == "" && c.Type != contracts.ChangeChanged {
			whole[c.EntityID] = true
			if c.Type == contracts.ChangeRemoved {
				gone = append(gone, c.Name)
			}
		}
	}
	at := func(id string) int {
		if i, ok := owner[id]; ok {
			return i
		}
		return -1
	}
	out := []pictureChange{}
	subject := map[string]string{}
	verbs := map[string][]string{}
	var order []string
	for _, c := range changes {
		if inventory.IsRuntime(c) {
			continue
		}
		name := plainName(c.Name)
		if c.Field == "edge" {
			// The connections of a thing that came or went are part of that news.
			ed, ok := edges[c.EntityID]
			if ok && (whole[ed.From] || whole[ed.To]) || slices.ContainsFunc(gone, func(n string) bool {
				return c.Type == contracts.ChangeRemoved && (strings.HasPrefix(c.Name, n+" -> ") || strings.HasSuffix(c.Name, " -> "+n))
			}) {
				continue
			}
			text := "New connection: "
			if c.Type == contracts.ChangeRemoved {
				text = "Connection gone: "
			}
			i := at(ed.From)
			if i < 0 {
				i = at(ed.To)
			}
			out = append(out, pictureChange{text + strings.Replace(name, " -> ", " to ", 1) + ".", i})
			continue
		}
		var verb string
		switch {
		case c.Type == contracts.ChangeAdded:
			verb = "is new"
		case c.Type == contracts.ChangeRemoved:
			verb = "is gone"
		case whole[c.EntityID] && c.Field != "unpinned":
			continue
		case c.Field == "unpinned":
			verb = "now downloads its newest version every time it starts"
		case c.Field == "version", c.Field == "sha256" && c.Kind != contracts.KindConfigSource:
			verb = "was updated"
		case c.Field == "sha256", c.Field == "config":
			verb = "was edited"
		case c.Field == "path", c.Field == "install_origin":
			verb = "moved"
		case c.Field == "value_present" && c.After == "true":
			verb = "was filled in"
		case c.Field == "value_present":
			verb = "was emptied"
		default:
			verb = "changed"
		}
		if subject[c.EntityID] == "" {
			subject[c.EntityID] = name + ", " + kindWords(c.Kind) + ", "
			order = append(order, c.EntityID)
		}
		verbs[c.EntityID] = appendOnce(verbs[c.EntityID], verb)
	}
	for _, id := range order {
		out = append(out, pictureChange{subject[id] + strings.Join(verbs[id], " and ") + ".", at(id)})
	}
	return out
}

func (a *App) cmdPicture(args []string) error {
	fs := a.flags("picture")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{"picture: unexpected arguments " + strings.Join(pos, " ")}
	}
	if err := a.open(); err != nil {
		return err
	}
	sc, err := a.st.LatestCompleteScan()
	if err != nil {
		return errors.New("no completed scan yet; run 'thrianta scan'")
	}
	inv, err := a.st.Current()
	if err != nil {
		return err
	}
	all, err := a.st.Changes("")
	if err != nil {
		return err
	}
	scans, err := a.st.Scans()
	if err != nil {
		return err
	}
	changes := slices.DeleteFunc(all, func(c contracts.ChangeEvent) bool { return c.ScanID != sc.ID })
	p := buildPicture(inv, changes)
	p.When = sc.Finished
	p.First = !slices.ContainsFunc(scans, func(s store.ScanRow) bool { return s.Seq < sc.Seq && s.Status == "complete" })

	d, err := a.DataDir()
	if err != nil {
		return err
	}
	path := filepath.Join(d, "picture.html")
	if err := writePicture(path, p); err != nil {
		return err
	}
	if a.json {
		return a.printJSON(map[string]string{"scan_id": sc.ID, "path": path})
	}
	fmt.Fprintf(a.Out, "Picture of %s: %s, %s, %s\n  %s\nOpen that file in a browser. It is readable by you only and loads nothing from the network, but it names your AI tools: think before sharing it.\n",
		sc.ID, countNoun(len(p.Agents), "agent"), countNoun(len(p.Things), "connected thing"), countNoun(len(p.Changes), "change"), path)
	return nil
}

// writePicture replaces the file in one step. CreateTemp makes it 0600, and
// the rename replaces a planted symlink instead of writing through it.
func writePicture(path string, p picture) error {
	b, err := json.Marshal(p) // escapes <, > and &, so names cannot close the script element
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "picture-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(strings.Replace(pictureHTML, "/*DATA*/null", string(b), 1))
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
