package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

func TestDashboardChanges(t *testing.T) {
	ents := []contracts.Entity{{ID: "a", Name: "Agent", Kind: contracts.KindAgent}, {ID: "s", Name: "srv", Kind: contracts.KindMCPServer}, {ID: "n", Name: "node", Kind: contracts.KindExecutable}, {ID: "f", Name: "settings.json", Kind: contracts.KindConfigSource, Path: "/x/settings.json"}}
	inv := contracts.Inventory{Entities: ents, Edges: []contracts.Edge{{ID: "as", From: "a", To: "s"}, {ID: "sn", From: "s", To: "n"}}}
	ch := func(scan string, ty contracts.ChangeType, id, name string, k contracts.Kind, field, before, after string) contracts.ChangeEvent {
		return contracts.ChangeEvent{Type: ty, EntityID: id, Name: name, Kind: k, Field: field, Before: before, After: after, ScanID: scan}
	}
	const add, gone, chg = contracts.ChangeAdded, contracts.ChangeRemoved, contracts.ChangeChanged
	const agent, server, program, file, key = contracts.KindAgent, contracts.KindMCPServer, contracts.KindExecutable, contracts.KindConfigSource, contracts.KindCredentialRef
	for i, x := range []struct {
		c         contracts.ChangeEvent
		text, why string // why: a part of it; empty: ordinary
	}{
		{ch("1", add, "a", "Agent", agent, "", "", ""), "Agent was added", "your rights"},
		{ch("1", add, "s", "srv", server, "", "", ""), "srv was added", "influence"},
		{ch("1", add, "as", "Agent -> srv", "", "edge", "", "Agent --launches--> srv (both)"), "Agent now starts srv", ""}, // the new server is there already
		{ch("1", add, "k", "KEY", key, "", "", ""), "KEY was added", "log in as you"},
		{ch("1", add, "n", "node", program, "", "", ""), "node was added", ""},
		{ch("2", add, "as", "Agent -> srv", "", "edge", "", "Agent --launches--> srv (both)"), "Agent now starts srv", "could not reach"},
		{ch("2", add, "sn", "srv -> node", "", "edge", "", "srv --uses--> node (configured)"), "srv now uses node", ""},
		{ch("2", gone, "zz", "Old -> srv", "", "edge", "Old --launches--> srv (both)", ""), "Old no longer starts srv", ""},
		{ch("2", gone, "k", "KEY", key, "", "", ""), "KEY is gone", ""},
		{ch("2", chg, "n", "node", program, "version", "1", "2"), "node has another version", ""},
		{ch("2", chg, "n", "node", program, "sha256", "x", "y"), "node was changed", ""},
		{ch("3", chg, "n", "node", program, "sha256", "x", "y"), "node was changed", "its version did not"},
		{ch("3", chg, "n", "node", program, "version", "2", ""), "node the version is not known any more", ""},
		{ch("3", chg, "n", "node", program, "path", "/a", "/b"), "node has another path", "same name"},
		{ch("3", chg, "n", "node", program, "path", "/a", ""), "node the path is not known any more", ""},
		{ch("3", chg, "a", "Agent", agent, "install_origin", "homebrew", "unknown"), "Agent was installed in another way", "cannot tell"},
		{ch("3", chg, "a", "Agent", agent, "install_origin", "homebrew", "npm"), "Agent was installed in another way", "another source"},
		{ch("3", chg, "a", "Agent", agent, "hook_events", "PreToolUse", ""), "Agent runs other hooks", "cannot ask you"},
		{ch("3", chg, "f", "settings.json", file, "sha256", "x", "y"), "settings.json was changed", "what an agent may do"},
		{ch("3", chg, "s", "srv", server, "config", "{}", "{}"), "srv has other settings", "something else"},
		{ch("3", chg, "s", "srv", server, "unpinned", "", "npx"), "srv now downloads its newest version at every start", "takes over"},
		{ch("3", chg, "k", "KEY", key, "value_present", "false", "true"), "KEY has a value now", "can be used"},
	} {
		s := newChangeSet(newView(inv), inv, []contracts.ChangeEvent{
			ch("1", add, "s", "srv", server, "", "", ""), ch("2", chg, "n", "node", program, "version", "1", "2")})
		got := s.of(x.c)
		if got.Item+" "+got.Text != x.text || (got.Why == "") != (x.why == "") || !strings.Contains(got.Why, x.why) {
			t.Errorf("%d: %+v, want %q %q", i, got, x.text, x.why)
		}
	}
	if x := newChangeSet(newView(inv), inv, nil).of(ch("3", chg, "f", "settings.json", file, "sha256", "x", "y")); x.Detail != "/x/settings.json" || x.Open != "f" {
		t.Errorf("%+v", x)
	}

	for _, x := range []struct {
		l         memoryLine
		text, why string
	}{
		{memoryLine{Hash: "h", By: "claude-code:1"}, "was changed by Claude Code", ""},
		{memoryLine{Hash: "h"}, "was changed", "does not know"},
		{memoryLine{Hash: "h", By: "claude-code:1", Outside: true}, "was changed by Claude Code", "texts from outside"},
		{memoryLine{Hash: "h", By: "claude-code:1", Outside: true, Orders: true}, "was changed by Claude Code", "looks like orders"},
		{memoryLine{By: byAge}, "expired, because you did not confirm it", ""},
		{memoryLine{}, "was deleted", ""},
	} {
		x.l.File, x.l.Time = "/m/a.md", time.Now()
		if got := noteChange(x.l, "~/a.md"); got.Item != "a.md" || got.Text != x.text || (got.Why == "") != (x.why == "") || !strings.Contains(got.Why, x.why) {
			t.Errorf("%+v, want %q %q", got, x.text, x.why)
		}
	}
}
