package discovery

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"go.yaml.in/yaml/v3"

	"github.com/alvinneal/Thrianta/internal/redact"
)

// decodeTree decodes a config file into a transient generic tree. The tree
// may contain secret values; it never leaves the parse functions in this
// file, which copy out only redacted, typed data.
func decodeTree(data []byte, format string) (map[string]any, error) {
	var root map[string]any
	switch format {
	case "codex_toml", "toml":
		if err := toml.Unmarshal(data, &root); err != nil {
			return nil, fmt.Errorf("toml: %w", sanitizeErr(err))
		}
	case "yaml":
		if err := yaml.Unmarshal(data, &root); err != nil {
			return nil, fmt.Errorf("yaml: %w", sanitizeErr(err))
		}
	default: // all JSON flavours accept JSONC
		dec := json.NewDecoder(bytes.NewReader(stripJSONC(data)))
		dec.UseNumber()
		if err := dec.Decode(&root); err != nil {
			return nil, fmt.Errorf("json: %w", sanitizeErr(err))
		}
	}
	if root == nil {
		root = map[string]any{}
	}
	return root, nil
}

// sanitizeErr drops decoder messages, which can quote file content.
func sanitizeErr(err error) error {
	var se *json.SyntaxError
	if errors.As(err, &se) {
		return fmt.Errorf("syntax error at byte %d", se.Offset)
	}
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) {
		return fmt.Errorf("unexpected %s at byte %d", te.Value, te.Offset)
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return errors.New("unexpected end of document")
	}
	var tde *toml.DecodeError
	if errors.As(err, &tde) {
		r, c := tde.Position()
		return fmt.Errorf("syntax error at line %d column %d", r, c)
	}
	return errors.New("malformed document")
}

// stripJSONC removes // and /* */ comments and trailing commas outside
// strings, turning JSONC (VS Code, OpenCode) into JSON.
func stripJSONC(in []byte) []byte {
	out := make([]byte, 0, len(in))
	inStr, esc := false, false
	for i := 0; i < len(in); i++ {
		c := in[i]
		if inStr {
			out = append(out, c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			out = append(out, c)
			continue
		}
		if c == '/' && i+1 < len(in) && in[i+1] == '/' {
			for i < len(in) && in[i] != '\n' {
				i++
			}
			if i < len(in) {
				out = append(out, '\n')
			}
			continue
		}
		if c == '/' && i+1 < len(in) && in[i+1] == '*' {
			i += 2
			for i+1 < len(in) && !(in[i] == '*' && in[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		if c == ',' {
			if j := skipSpaceAndComments(in, i+1); j < len(in) && (in[j] == '}' || in[j] == ']') {
				continue
			}
		}
		out = append(out, c)
	}
	return out
}

func skipSpaceAndComments(in []byte, j int) int {
	for j < len(in) {
		switch {
		case in[j] == ' ' || in[j] == '\t' || in[j] == '\n' || in[j] == '\r':
			j++
		case in[j] == '/' && j+1 < len(in) && in[j+1] == '/':
			for j < len(in) && in[j] != '\n' {
				j++
			}
		case in[j] == '/' && j+1 < len(in) && in[j+1] == '*':
			j += 2
			for j+1 < len(in) && !(in[j] == '*' && in[j+1] == '/') {
				j++
			}
			j += 2
		default:
			return j
		}
	}
	return j
}

// KeyInfo describes an env var or header without its value.
type KeyInfo struct {
	Name    string
	Present bool   // value non-empty
	Ref     string // value is purely a reference to this variable / input
	Secret  bool   // name or value looks like a credential
}

// CredFinding is a credential located inside a server definition.
type CredFinding struct {
	Name    string // flag, env var, header, query key ...
	Source  string // mcp_env | mcp_header | mcp_arg | mcp_url | mcp_key | env_file
	KeyPath string // key path inside the file
	Present bool
	Ref     string
}

// ParsedServer is a redacted MCP server definition.
type ParsedServer struct {
	Name              string
	KeyPath           string
	Scope             string // overrides the config scope (claude "local")
	ProjectPath       string
	Transport         string
	TransportDeclared bool
	Command           string
	Args              []string
	URL               string
	Cwd               string
	Env               []KeyInfo
	Headers           []KeyInfo
	EnvVarRefs        []string // host env vars the server reads (passthrough, bearer token vars)
	Disabled          bool
	Creds             []CredFinding
}

// ParsedConfig is the redacted content of one config file.
type ParsedConfig struct {
	Servers    []ParsedServer
	HookEvents []string
	Projects   []string
	Secrets    []CredFinding // secret-named keys outside server definitions
	KeyPaths   []string      // credentials role: secret-looking key paths
	AnyValue   bool          // credentials role: at least one such key has a value
}

func asMap(v any) (map[string]any, bool) { m, ok := v.(map[string]any); return m, ok }

func asString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}

func asStrings(v any) []string {
	switch x := v.(type) {
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			switch e.(type) {
			case map[string]any, []any: // not an argument; may hold secrets
				out = append(out, redact.Marker)
			default:
				out = append(out, asString(e))
			}
		}
		return out
	case []string:
		return x
	case string:
		return []string{x}
	}
	return nil
}

func isTrue(v any) bool  { b, ok := v.(bool); return ok && b }
func isFalse(v any) bool { b, ok := v.(bool); return ok && !b }

func sortedMapKeys(m map[string]any) []string {
	k := make([]string, 0, len(m))
	for s := range m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}

// parseConfig extracts servers, hooks and project paths per format.
func parseConfig(data []byte, format, role string) (*ParsedConfig, error) {
	root, err := decodeTree(data, format)
	if err != nil {
		return nil, err
	}
	pc := &ParsedConfig{}
	if role == "credentials" {
		for _, f := range walkSecretKeys(root, "", nil) {
			pc.KeyPaths = append(pc.KeyPaths, f.KeyPath)
			pc.AnyValue = pc.AnyValue || f.Present
		}
		sort.Strings(pc.KeyPaths)
		return pc, nil
	}
	servers := func(v any, base, scope, project string) {
		m, ok := asMap(v)
		if !ok {
			return
		}
		for _, name := range sortedMapKeys(m) {
			sm, ok := asMap(m[name])
			if !ok {
				continue
			}
			s := extractServer(name, sm, base+"."+name, format)
			s.Scope, s.ProjectPath = scope, project
			pc.Servers = append(pc.Servers, s)
		}
	}
	switch format {
	case "claude_json":
		servers(root["mcpServers"], "mcpServers", "", "")
		if projs, ok := asMap(root["projects"]); ok {
			for _, p := range sortedMapKeys(projs) {
				pc.Projects = append(pc.Projects, p)
				if pm, ok := asMap(projs[p]); ok {
					servers(pm["mcpServers"], "projects."+p+".mcpServers", "local", p)
				}
			}
		}
	case "mcp_json", "gemini_settings", "json":
		servers(root["mcpServers"], "mcpServers", "", "")
	case "vscode_mcp":
		servers(root["servers"], "servers", "", "")
	case "vscode_settings":
		if mm, ok := asMap(root["mcp"]); ok {
			servers(mm["servers"], "mcp.servers", "", "")
		}
	case "opencode":
		if mm, ok := asMap(root["mcp"]); ok {
			if inner, ok := asMap(mm["servers"]); ok {
				servers(inner, "mcp.servers", "", "")
			} else {
				servers(mm, "mcp", "", "")
			}
		}
	case "codex_toml":
		servers(root["mcp_servers"], "mcp_servers", "", "")
	}
	// secret-named keys elsewhere (e.g. Claude Code settings "env": {"ANTHROPIC_API_KEY": ...})
	for _, f := range walkSecretKeys(root, "", nil) {
		inServer := false
		for _, sv := range pc.Servers {
			if f.KeyPath == sv.KeyPath || strings.HasPrefix(f.KeyPath, sv.KeyPath+".") {
				inServer = true
				break
			}
		}
		if !inServer && !strings.HasPrefix(f.KeyPath, "hooks.") && !strings.HasPrefix(f.KeyPath, "hooks[") {
			f.Source = "config_key"
			pc.Secrets = append(pc.Secrets, f)
		}
	}
	if hm, ok := asMap(root["hooks"]); ok {
		for _, ev := range sortedMapKeys(hm) {
			if hm[ev] != nil {
				pc.HookEvents = append(pc.HookEvents, ev)
			}
		}
	}
	return pc, nil
}

func normalizeTransport(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "stdio", "local":
		return "stdio"
	case "http", "streamable-http", "streamablehttp", "streamable_http", "remote":
		return "http"
	case "sse":
		return "sse"
	case "ws", "websocket":
		return "ws"
	}
	return ""
}

func extractServer(name string, m map[string]any, keyPath, format string) ParsedServer {
	s := ParsedServer{Name: name, KeyPath: keyPath}
	// command: string, or array (OpenCode: command[0] + args)
	var cmd []string
	switch c := m["command"].(type) {
	case string:
		cmd = []string{c}
	case []any:
		cmd = asStrings(c)
	}
	args := asStrings(m["args"])
	if len(cmd) == 1 && strings.ContainsAny(strings.TrimSpace(cmd[0]), " \t") && len(args) == 0 {
		// whole command line in one string: split for redaction and launcher analysis
		cmd = redact.Words(cmd[0])
	}
	if len(cmd) == 0 {
		cmd = []string{""}
	}
	// redacted together: what a flag means depends on the program, and the
	// first word can be an assignment ("TOKEN=x npx server")
	red, finds := redact.Args(append(append([]string{}, cmd...), args...))
	s.Command = red[0]
	if len(red) > 1 {
		s.Args = red[1:]
	}
	for _, f := range finds {
		kp := keyPath + ".command"
		if f.Index > 0 {
			kp = fmt.Sprintf("%s.args[%d]", keyPath, f.Index-1)
		}
		s.Creds = append(s.Creds, CredFinding{Name: f.Name, Source: "mcp_arg", KeyPath: kp, Present: true})
	}
	// URL
	rawURL := ""
	urlKey := ""
	for _, k := range []string{"httpUrl", "url", "serverUrl"} {
		if u := asString(m[k]); u != "" {
			rawURL, urlKey = u, k
			break
		}
	}
	if rawURL != "" {
		u, finds := redact.URL(rawURL)
		s.URL = u
		for _, f := range finds {
			s.Creds = append(s.Creds, CredFinding{Name: f.Name, Source: "mcp_url", KeyPath: keyPath + "." + urlKey, Present: true})
		}
	}
	s.Cwd = redact.Value(asString(m["cwd"]))
	// transport
	t := asString(m["type"])
	if t == "" {
		t = asString(m["transport"])
	}
	if s.Transport = normalizeTransport(t); s.Transport != "" {
		s.TransportDeclared = true
	} else {
		switch {
		case urlKey == "httpUrl":
			s.Transport, s.TransportDeclared = "http", true
		case urlKey == "url" && format == "gemini_settings":
			s.Transport, s.TransportDeclared = "sse", true
		case rawURL != "":
			s.Transport = "http"
		case s.Command != "":
			s.Transport = "stdio"
		}
	}
	s.Disabled = isTrue(m["disabled"]) || isFalse(m["enabled"])
	// env (values dropped here)
	for _, k := range []string{"env", "environment"} {
		if em, ok := asMap(m[k]); ok {
			for _, name := range sortedMapKeys(em) {
				ki := keyInfo(name, asString(em[name]))
				s.Env = append(s.Env, ki)
				if ki.Ref != "" && !strings.HasPrefix(ki.Ref, "input:") {
					s.EnvVarRefs = append(s.EnvVarRefs, ki.Ref)
				}
				if ki.Secret {
					s.Creds = append(s.Creds, CredFinding{Name: name, Source: "mcp_env", KeyPath: keyPath + "." + k + "." + name, Present: ki.Present, Ref: ki.Ref})
				}
			}
		}
	}
	for _, name := range asStrings(m["env_vars"]) { // codex: passthrough names
		if name = envName(name); name == "" {
			continue
		}
		s.Env = append(s.Env, KeyInfo{Name: name, Ref: name, Secret: redact.IsSecretName(name)})
		s.EnvVarRefs = append(s.EnvVarRefs, name)
	}
	if ef := asString(m["envFile"]); ef != "" {
		s.Creds = append(s.Creds, CredFinding{Name: redact.Value(ef), Source: "env_file", KeyPath: keyPath + ".envFile", Present: true})
	}
	// headers (values dropped here)
	for _, k := range []string{"headers", "http_headers"} {
		if hm, ok := asMap(m[k]); ok {
			for _, name := range sortedMapKeys(hm) {
				ki := keyInfo(name, asString(hm[name]))
				s.Headers = append(s.Headers, ki)
				if ki.Ref != "" && !strings.HasPrefix(ki.Ref, "input:") {
					s.EnvVarRefs = append(s.EnvVarRefs, ki.Ref)
				}
				if ki.Secret {
					s.Creds = append(s.Creds, CredFinding{Name: name, Source: "mcp_header", KeyPath: keyPath + "." + k + "." + name, Present: ki.Present, Ref: ki.Ref})
				}
			}
		}
	}
	if hm, ok := asMap(m["env_http_headers"]); ok { // codex: header -> env var name
		for _, name := range sortedMapKeys(hm) {
			v := envName(asString(hm[name]))
			s.Headers = append(s.Headers, KeyInfo{Name: name, Present: asString(hm[name]) != "", Ref: v, Secret: true})
			if v != "" {
				s.EnvVarRefs = append(s.EnvVarRefs, v)
				s.Creds = append(s.Creds, CredFinding{Name: name, Source: "mcp_header", KeyPath: keyPath + ".env_http_headers." + name, Present: true, Ref: v})
			}
		}
	}
	if v := envName(asString(m["bearer_token_env_var"])); v != "" {
		s.EnvVarRefs = append(s.EnvVarRefs, v)
	}
	// any other secret-named key with a value, at any depth (e.g. oauth.client_secret, apiKey)
	skip := map[string]bool{"env": true, "environment": true, "headers": true, "http_headers": true, "env_http_headers": true, "args": true, "command": true, "url": true, "httpUrl": true, "serverUrl": true, "bearer_token_env_var": true, "env_vars": true, "envFile": true}
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		mm, ok := asMap(v)
		if !ok {
			return
		}
		for _, k := range sortedMapKeys(mm) {
			if prefix == keyPath && skip[k] {
				continue
			}
			child := mm[k]
			if cm, ok := asMap(child); ok {
				walk(prefix+"."+k, cm)
				continue
			}
			if redact.IsSecretName(k) && !strings.HasSuffix(strings.ToLower(k), "_env_var") {
				str := asString(child)
				if _, isBool := child.(bool); isBool || str == "" {
					continue
				}
				s.Creds = append(s.Creds, CredFinding{Name: k, Source: "mcp_key", KeyPath: prefix + "." + k, Present: true, Ref: redact.ValueRef(str)})
			}
		}
	}
	walk(keyPath, m)
	return s
}

var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// envName returns v if it can be the name of an environment variable, else
// "": people paste the token itself where a config asks for the name.
func envName(v string) string {
	if !envNameRE.MatchString(v) || redact.LooksLikeSecretValue(v) {
		return ""
	}
	return v
}

func keyInfo(name, value string) KeyInfo {
	ki := KeyInfo{Name: name, Present: strings.TrimSpace(value) != "", Ref: redact.ValueRef(value)}
	ki.Secret = redact.IsSecretName(name) || (ki.Ref == "" && redact.LooksLikeSecretValue(value))
	if strings.EqualFold(name, "authorization") || strings.EqualFold(name, "cookie") {
		ki.Secret = true
	}
	if ki.Ref == "" && ki.Secret {
		// "Bearer ${TOKEN}" style: keep the referenced variable name
		if i := strings.Index(value, "${"); i >= 0 {
			if j := strings.Index(value[i:], "}"); j > 0 {
				ki.Ref = redact.ValueRef(value[i : i+j+1])
			}
		}
	}
	return ki
}

// walkSecretKeys returns key paths whose names look like credentials and
// whose values are non-empty strings. Values are only tested for emptiness
// and for being a pure variable reference.
func walkSecretKeys(v any, prefix string, out []CredFinding) []CredFinding {
	switch x := v.(type) {
	case map[string]any:
		for _, k := range sortedMapKeys(x) {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			switch child := x[k].(type) {
			case map[string]any, []any:
				out = walkSecretKeys(child, p, out)
			case string:
				if redact.IsStrongSecretName(k) {
					out = append(out, CredFinding{Name: k, KeyPath: p, Present: strings.TrimSpace(child) != "", Ref: redact.ValueRef(child)})
				}
			}
		}
	case []any:
		for i, e := range x {
			out = walkSecretKeys(e, fmt.Sprintf("%s[%d]", prefix, i), out)
		}
	}
	return out
}
