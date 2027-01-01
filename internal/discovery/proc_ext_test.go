package discovery

import (
	"testing"

	"github.com/alvinneal/Thrianta/internal/contracts"
	"github.com/alvinneal/Thrianta/internal/platform"
)

// Copilot and other AI extensions run inside the editor's extension host;
// they are marked running from their helper processes or from processes
// running code out of the extension's directory.
func TestExtensionsRunningInsideEditor(t *testing.T) {
	ext := "/home/alice/.vscode/extensions/anthropic.claude-code-2.1.300"
	r := runProcs(t, platform.ProcessSnapshot{Processes: []platform.Process{
		proc(1, 0, "/sbin/init", "init"),
		proc(10, 1, "/usr/share/code/code", "/usr/share/code/code"),
		proc(11, 10, "/usr/share/code/code", "/usr/share/code/code", "--type=zygote"),
		proc(12, 10, "/usr/share/code/code", "/usr/share/code/code", "--type=utility", "--utility-sub-type=node.mojom.NodeService"),
		proc(13, 12, "/usr/share/code/resources/app/node_modules.asar.unpacked/@microsoft/copilot-sdk-linux-x64/prebuilds/linux-x64/copilot-runtime",
			"copilot-runtime", "--headless", "--stdio"),
		proc(14, 12, ext+"/resources/native-binary/claude", ext+"/resources/native-binary/claude", "--output-format", "stream-json"),
		// a copilot-runtime NOT under the editor must not count
		proc(20, 1, "/opt/other/copilot-runtime", "copilot-runtime"),
	}})
	cop := find(r, contracts.KindExtension, "GitHub Copilot Chat")
	if cop == nil || cop.Status != contracts.StatusRunning || len(cop.Attributes.PIDs) != 1 || cop.Attributes.PIDs[0] != 13 {
		t.Fatalf("Copilot Chat in VS Code not running: %+v", cop)
	}
	if cop.Attributes.Category != ExtRoleAgent {
		t.Errorf("Copilot Chat must be an agent extension, got %q", cop.Attributes.Category)
	}
	cc := find(r, contracts.KindExtension, "Claude Code for VS Code")
	if cc == nil || cc.Status != contracts.StatusRunning {
		t.Fatalf("extension running from its own directory: %+v", cc)
	}
	vs := find(r, contracts.KindAgent, "Visual Studio Code")
	if vs == nil || !hasEdge(r, vs.ID, contracts.RelUses, cop.ID) {
		t.Fatal("editor -> extension edge missing")
	}
	for _, e := range r.Edges {
		if e.From == vs.ID && e.To == cop.ID && e.State != contracts.EdgeBoth {
			t.Errorf("edge should be configured and observed, got %s", e.State)
		}
	}
	// editor not running: extension stays present
	r = runProcs(t, platform.ProcessSnapshot{Processes: []platform.Process{proc(1, 0, "/sbin/init", "init"), proc(20, 1, "/opt/other/copilot-runtime", "copilot-runtime")}})
	if cop := find(r, contracts.KindExtension, "GitHub Copilot Chat"); cop == nil || cop.Status != contracts.StatusPresent {
		t.Errorf("Copilot Chat without a running editor: %+v", cop)
	}
}

func TestToolOnlyExtensionsAreNotAgents(t *testing.T) {
	in, _ := fixtureInput(t, "linux")
	r := scanOne(t, ExtensionScanner{}, in, &Result{})
	for _, e := range r.Entities {
		if e.Kind != contracts.KindExtension {
			continue
		}
		switch e.Name {
		case "GitHub Copilot Chat", "Claude Code for VS Code":
			if e.Attributes.Category != ExtRoleAgent {
				t.Errorf("%s: category %q", e.Name, e.Attributes.Category)
			}
		}
		if e.Attributes.Category != ExtRoleAgent && e.Attributes.Category != ExtRoleTools {
			t.Errorf("%s: no role", e.Name)
		}
	}
}
