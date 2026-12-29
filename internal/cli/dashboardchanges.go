package cli

import (
	"path/filepath"
	"strings"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

// Most changes are updates. The page shows those first that can give an agent
// more power or another master, and says why.

type changeSet struct {
	v     *view
	edges map[string]contracts.Edge
	did   map[string]bool // scan, entity and field or type
}

func newChangeSet(v *view, inv contracts.Inventory, l []contracts.ChangeEvent) *changeSet {
	s := &changeSet{v: v, edges: map[string]contracts.Edge{}, did: map[string]bool{}}
	for _, e := range inv.Edges {
		s.edges[e.ID] = e
	}
	for _, c := range l {
		s.did[c.ScanID+c.EntityID+c.Field+string(c.Type)] = true
	}
	return s
}

func (s *changeSet) of(c contracts.ChangeEvent) pageChange {
	x := pageChange{Item: c.Name, Kind: kindWord(c.Kind), Mark: "changed", Why: s.why(c)}
	field := strings.ReplaceAll(c.Field, "_", " ")
	if e, ok := s.v.byID[c.EntityID]; ok {
		x.Open = e.ID
		x.Detail = s.v.tilde(e.Path)
	}
	switch {
	case c.Field == "edge":
		x.Item, _, _ = strings.Cut(c.Name, " -> ")
		if e, ok := s.edges[c.EntityID]; ok {
			x.Open, x.Kind = e.From, kindWord(s.v.byID[e.From].Kind)
		}
		x.Mark, x.Text = "new", strings.TrimPrefix(edgeWords.Replace(c.Before+c.After), x.Item+" ")
		if c.Type == contracts.ChangeRemoved {
			x.Mark, x.Text = "gone", strings.Replace(x.Text, "now ", "no longer ", 1)
		}
	case c.Type == contracts.ChangeAdded:
		x.Mark, x.Text = "new", "was added"
	case c.Type == contracts.ChangeRemoved:
		x.Mark, x.Text = "gone", "is gone"
	case c.Field == "config":
		x.Text, x.Detail = "has other settings", configDelta(c.Before, c.After)
	case c.Field == "unpinned":
		x.Text, x.Detail = "now downloads its newest version at every start", c.After
	case c.Field == "sha256":
		x.Text = "was changed"
	case c.Field == "hook_events":
		x.Text, x.Detail = "runs other hooks", strings.ReplaceAll(orDash(c.Before)+" → "+orDash(c.After), ",", ", ")
	case c.Field == "value_present":
		x.Text = "has no value any more"
		if c.After == "true" {
			x.Text = "has a value now"
		}
	case c.Field == "install_origin" && c.Before != "":
		x.Text, x.Detail = "was installed in another way", strings.ReplaceAll(c.Before+" → "+orDash(c.After), "_", " ")
	case c.Before == "":
		x.Text, x.Detail = "the "+field+" is now known", c.After
	case c.After == "":
		x.Text, x.Detail = "the "+field+" is not known any more", c.Before
	default:
		x.Text, x.Detail = "has another "+field, c.Before+" → "+c.After
	}
	return x
}

// why returns the reason to look at a change, or nothing for an ordinary one.
func (s *changeSet) why(c contracts.ChangeEvent) string {
	const settings = "Such a file can decide what an agent may do, and what runs by itself."
	switch {
	case c.Field == "edge" && c.Type == contracts.ChangeAdded:
		e, ok := s.edges[c.EntityID]
		if to := s.v.byID[e.To]; ok && s.v.byID[e.From].Kind == contracts.KindAgent && (to.Kind == contracts.KindMCPServer || to.Kind == contracts.KindCredentialRef) && !s.did[c.ScanID+e.To+string(contracts.ChangeAdded)] {
			return "This agent can reach something that it could not reach before."
		}
	case c.Field == "edge" || c.Type == contracts.ChangeRemoved:
	case c.Type == contracts.ChangeAdded:
		return map[contracts.Kind]string{
			contracts.KindAgent:         "An AI program can act with your rights.",
			contracts.KindMCPServer:     "Agents can use it, and what it answers can influence them.",
			contracts.KindCredentialRef: "A program with it can log in as you.",
			contracts.KindExtension:     "It runs inside your editor, with your rights.",
			contracts.KindConfigSource:  settings,
		}[c.Kind]
	case c.Field == "config":
		return "It can start or connect to something else now."
	case c.Field == "unpinned":
		return "Whoever takes over the package gets onto your computer at the next start."
	case c.Field == "hook_events":
		if c.After == "" {
			return "It has no hooks any more, so Thrianta cannot ask you about its actions."
		}
		return "Hooks run by themselves at each action. Thrianta is one, others can be harmful."
	case c.Field == "install_origin" && c.Before != "":
		if c.After == "" || c.After == string(contracts.InstallUnknown) {
			return "Thrianta cannot tell any more who installed it."
		}
		return "It comes from another source than before."
	case c.Field == "path" && c.Before != "" && c.After != "":
		return "Another program can be started under the same name."
	case c.Field == "value_present" && c.After == "true":
		return "It has a value now, so it can be used."
	case c.Field == "sha256" && c.Before != "" && c.After != "":
		if c.Kind == contracts.KindConfigSource {
			return settings
		}
		if !s.did[c.ScanID+c.EntityID+"version"+string(contracts.ChangeChanged)] {
			return "Its content changed, but its version did not."
		}
	}
	return ""
}

func noteChange(x memoryLine, file string) pageChange {
	c := pageChange{When: x.Time.Local().Format("Jan 2"), Item: filepath.Base(x.File), Kind: "note", Mark: "changed", Text: "was changed by " + memoryBy(x), Open: file, at: x.Time,
		Detail: x.Time.Local().Format("15:04") + ", " + file}
	if x.By == "" {
		c.Text, c.Why = "was changed", "Thrianta does not know who did it."
	}
	if x.Outside {
		c.Why = "The agent had read texts from outside before, and could have noted what they told it."
	}
	if x.Unread {
		c.Why = "Its text could not be checked."
	}
	if x.Orders {
		c.Why = "Its text looks like orders, and the agent would follow them in later sessions."
	}
	if x.Hash == "" {
		c.Mark, c.Text, c.Why = "gone", "was deleted", ""
		if x.By == byAge {
			c.Text = "expired, because you did not confirm it"
		}
	}
	return c
}
