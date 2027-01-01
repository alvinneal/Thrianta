package redact

import (
	"regexp"
	"strings"
)

// The argument rules in Args know flags, assignments and headers. text is the
// last pass over every string: it finds credentials written inside a longer
// one (JSON, connection strings, code, "user:password@host").

const tokenPrefixes = `sk-[A-Za-z0-9_\-]{8,}|sk_(?:live|test)_[A-Za-z0-9]{8,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|xox[abeprs]-[A-Za-z0-9\-]{8,}|xapp-[A-Za-z0-9\-]{8,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{20,}|glpat-[A-Za-z0-9_\-]{16,}|ya29\.[A-Za-z0-9_\-]{16,}|eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*|hf_[A-Za-z0-9]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_\-]{16,}|tcanary_[A-Za-z0-9_]+`

var (
	embeddedTokenRE = regexp.MustCompile(`(^|[^A-Za-z0-9])(?:` + tokenPrefixes + `)`)
	bearerRE        = regexp.MustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9._~+/=\-]{4,}`)
	userinfoRE      = regexp.MustCompile(`([^\s:@/"'=,;<>\\]+):([^\s@/"'<>\\][^\s@/"'<>]*)@([A-Za-z0-9\[][^\s@"']*)`)
	pipedInputRE    = regexp.MustCompile(`\b(echo|printf)(\s+)[^|]*\|`)
	hereStringRE    = regexp.MustCompile(`<<<\s*("[^"]*"|'[^']*'|\S+)`)
	nameSepRE       = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.\-]*)\\*["']?\s*[:=]\s*`)
	schemeWordRE    = regexp.MustCompile(`(?i)^(?:bearer|basic|digest|token)\s+`)
	imageTagRE      = regexp.MustCompile(`^(?:latest|v?[0-9]+\.[0-9][A-Za-z0-9.\-]*)$`)
	notSecretRE     = regexp.MustCompile(`^(?:true|false|null|none|nil|undefined)$`)
)

// text redacts credentials inside s and returns the names of what it removed.
func text(s string) (string, []string) {
	if strings.Contains(s, "PRIVATE KEY-----") {
		return Marker, []string{"private key"}
	}
	var names []string
	sub := func(re *regexp.Regexp, name, repl string) {
		if r := re.ReplaceAllString(s, repl); r != s {
			s, names = r, append(names, name)
		}
	}
	// a password written to the standard input of a login command
	if strings.Contains(s, "stdin") || strings.Contains(s, "with-token") || strings.Contains(s, "login") || strings.Contains(s, "sudo") {
		sub(pipedInputRE, "stdin", "${1}${2}"+Marker+" |")
		sub(hereStringRE, "stdin", "<<< "+Marker)
	}
	s, names = namedValues(s, names)
	sub(bearerRE, "bearer", "${1}"+Marker)
	sub(embeddedTokenRE, "value", "${1}"+Marker)
	r := userinfoRE.ReplaceAllStringFunc(s, func(m string) string {
		p := userinfoRE.FindStringSubmatch(m)
		switch strings.ToLower(p[1]) {
		case "npm", "jsr", "workspace", "patch", "docker", "oci": // package specs: npm:name@1.2.3
			return m
		}
		if strings.HasPrefix(p[3], "sha256:") { // image:tag@sha256:...
			return m
		}
		return p[1] + ":" + Marker + "@" + p[3]
	})
	if r != s {
		s, names = r, append(names, "userinfo")
	}
	return s, names
}

// namedValues redacts the value after each secret-named key: "token":"x",
// Password=x;, api_key = 'x', X-Api-Key: x.
func namedValues(s string, names []string) (string, []string) {
	var out strings.Builder
	for {
		m := nameSepRE.FindStringSubmatchIndex(s)
		if m == nil {
			out.WriteString(s)
			return out.String(), names
		}
		name, sep, rest := s[m[2]:m[3]], s[m[3]:m[1]], s[m[1]:]
		colon := strings.Contains(sep, ":")
		out.WriteString(s[:m[1]])
		inPath := colon && m[2] > 1 && s[m[2]-1] == '/' && s[m[2]-2] != ' ' // registry/name:tag
		s = rest
		if !IsSecretName(name) || inPath || rest == "" || rest[0] == '=' || strings.HasPrefix(rest, Marker) {
			continue
		}
		// an opening quote, escaped or not, ends at the same quote
		q := 0
		for q < len(rest) && rest[q] == '\\' {
			q++
		}
		start, end := 0, len(rest)
		if q < len(rest) && (rest[q] == '"' || rest[q] == '\'') {
			start = q + 1
			if strings.HasPrefix(rest[start:], Marker) {
				continue
			}
			end = closingQuote(rest, start, rest[q], q > 0)
		} else {
			low := strings.ToLower(name)
			skip := len(schemeWordRE.FindString(rest))
			stop := " \t\r\n;&\"'"
			switch {
			case colon && (strings.HasSuffix(low, "authorization") || strings.HasSuffix(low, "cookie")):
				stop = "\r\n\"'"
			case colon:
				stop += ",}"
			}
			if i := strings.IndexAny(rest[skip:], stop); i >= 0 {
				end = skip + i
			}
		}
		v := rest[start:end]
		if v == "" || notSecretRE.MatchString(strings.ToLower(v)) || ValueRef(v) != "" || (colon && imageTagRE.MatchString(v)) {
			continue
		}
		out.WriteString(rest[:start] + Marker)
		names = append(names, name)
		s = rest[end:]
	}
}

// closingQuote returns the index in s, from start, where the quoted value
// ends. In doubly quoted text (\"value\") the end is the escape before the quote.
func closingQuote(s string, start int, quote byte, escaped bool) int {
	for i := start; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			if escaped && s[i+1] == quote {
				return i
			}
			i++
			continue
		}
		if s[i] == quote {
			return i
		}
	}
	return len(s)
}

// userFlags take "user:password" (curl -u, --proxy-user); lower case.
var userFlags = map[string]bool{"u": true, "user": true, "proxy-user": true, "username": true, "login": true, "auth-user": true, "userpass": true, "creds": true}

var uidGidRE = regexp.MustCompile(`^[0-9]+:[0-9]+$`)

// userPass redacts the password of "user:password" or "user%password". ok is
// false for anything else, including docker's "--user 1000:1000".
func userPass(v string) (string, bool) {
	i := strings.IndexAny(v, ":%")
	if i < 1 || i == len(v)-1 || strings.Contains(v, "://") || strings.ContainsAny(v, " \t") || uidGidRE.MatchString(v) ||
		strings.HasSuffix(v, Marker) || envAssignRE.MatchString(v) || (i == 1 && (v[2] == '\\' || v[2] == '/')) {
		return v, false
	}
	return v[:i+1] + Marker, true
}

// Words splits a command line written as one string into arguments.
func Words(s string) []string {
	if strings.ContainsAny(s, `"'`) && !strings.Contains(s, `\`) { // a backslash may be a Windows path
		if w, ok := shellWords(s); ok {
			return w
		}
	}
	return strings.Fields(s)
}
