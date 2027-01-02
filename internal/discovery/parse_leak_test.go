package discovery

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestServerDefinitionsNeverKeepSecrets(t *testing.T) {
	for _, def := range []string{
		`{"command":"API_TOKEN=hunter2 npx","args":["-y","pkg"]}`,
		`{"command":"API_TOKEN=hunter2 npx -y pkg"}`,
		`{"command":"srv --password 'ab hunter2'"}`,
		`{"command":"mysql","args":["-uroot","-phunter2","db"]}`,
		`{"command":"sshpass","args":["-p","hunter2","ssh","h"]}`,
		`{"command":["redis-cli","-a","hunter2"]}`,
		`{"command":"x","args":["-y",{"name":"hunter2"},["hunter2"]]}`,
		`{"command":"x","env":{"DB_PASSWORD":"$hunter2"}}`,
		`{"url":"https://h","headers":{"Authorization":"%hunter2%"}}`,
		`{"url":"https://h","env_http_headers":{"Authorization":"Bearer hunter2"}}`,
		`{"url":"https://h","bearer_token_env_var":"hunter2-raw"}`,
		`{"command":"x","env_vars":["API_KEY=hunter2",{"name":"hunter2"}]}`,
		`{"url":"https://h/x;token=hunter2"}`,
	} {
		pc, err := parseConfig([]byte(`{"mcpServers":{"s":`+def+`}}`), "mcp_json", "mcp")
		if err != nil || len(pc.Servers) != 1 {
			t.Fatalf("%s: %v", def, err)
		}
		if b, _ := json.Marshal(pc); strings.Contains(string(b), "hunter2") {
			t.Errorf("%s leaked: %s", def, b)
		}
	}
	pc, _ := parseConfig([]byte(`{"mcpServers":{"s":{"command":"npx","args":["-y","pkg","--token","x"]}}}`), "mcp_json", "mcp")
	s := pc.Servers[0]
	if s.Command != "npx" || strings.Join(s.Args, " ") != "-y pkg --token <redacted>" || len(s.Creds) != 1 || s.Creds[0].KeyPath != "mcpServers.s.args[3]" {
		t.Errorf("%+v", s)
	}
}
