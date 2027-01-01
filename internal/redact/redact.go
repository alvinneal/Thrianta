// Package redact removes secret values from strings that come from config
// files and process command lines, at parse time, before they can reach any
// contract struct, log, database row or audit record.
//
// The policy is deliberately conservative: when in doubt, redact. Losing a
// non-secret argument costs a little fidelity; keeping a secret breaks a
// non-negotiable principle.
package redact

import (
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Marker replaces redacted values.
const Marker = "<redacted>"

var (
	nonSecretSuffixes = []string{"_path", "-path", "path", "_file", "-file", "_dir", "_url", "-url", "_uri", "_id", "-id", "_name", "_helper",
		"_env_var", "envvar", "_sock", "_socket", "_type", "_mode", "_endpoint", "_host", "_region", "_expiry", "_expires", "expiresat", "_ttl", "_count", "_length", "_header"}
	secretSubstrings = []string{"secret", "password", "passwd", "passphrase", "privatekey", "apikey", "accesstoken", "refreshtoken", "authtoken",
		"idtoken", "sessiontoken", "bearer", "credential", "accesskey", "oauthtoken", "passcode"}
	secretSuffixes   = []string{"token", "key", "pat", "pwd", "pass", "auth", "cookie", "signature", "authorization", "jwt"}
	exactSecretNames = map[string]bool{"pin": true, "otp": true, "secretid": true} // secret_id: Vault AppRole
	nonSecretNames   = map[string]bool{"ssh_auth_sock": true, "gpg_agent_info": true, "xauthority": true, "keyboard": true, "keymap": true,
		"monkey": true, "hotkey": true, "sortkey": true, "primarykey": true, "partitionkey": true, "oauth": true, "noauth": true, "no-auth": true,
		"skip-auth": true, "use-auth": true, "compat": true, "with-token": true, "bypass": true, "pwd": true, "oldpwd": true, "pwd_old": true,
		// these name a password-prompt program, not a password
		"git_askpass": true, "ssh_askpass": true, "sudo_askpass": true}
)

// IsSecretName reports whether a key/flag/env-var name looks like it names a
// credential value. Names of paths, ids and other metadata about a secret
// (API_KEY_FILE, AWS_ACCESS_KEY_ID) are not secret values themselves.
func IsSecretName(name string) bool {
	n := strings.ToLower(strings.TrimLeft(strings.TrimSpace(name), "-"))
	if n == "" || nonSecretNames[n] {
		return false
	}
	if exactSecretNames[strings.NewReplacer("_", "", "-", "").Replace(n)] {
		return true
	}
	// API_KEY_VALUE names the same thing as API_KEY
	n = strings.TrimSuffix(strings.TrimSuffix(n, "_value"), "-value")
	for _, suf := range nonSecretSuffixes {
		if strings.HasSuffix(n, suf) {
			return false
		}
	}
	compact := strings.NewReplacer("_", "", "-", "", ".", "", " ", "").Replace(n)
	for _, sub := range secretSubstrings {
		if strings.Contains(compact, sub) {
			return true
		}
	}
	for _, suf := range secretSuffixes {
		if strings.HasSuffix(compact, suf) {
			return true
		}
	}
	return false
}

var envStyleRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// IsStrongSecretName is a stricter IsSecretName for keys found in arbitrary
// config documents, where camelCase names ending in "Key" or "Token" are
// often harmless identifiers (e.g. "impressionKey"). It accepts names that
// contain an unambiguous credential word (apiKey, accessToken, password,
// secret ...), ENV_STYLE names with a secret suffix, and a few exact names.
func IsStrongSecretName(name string) bool {
	if !IsSecretName(name) {
		return false
	}
	n := strings.ToLower(strings.TrimLeft(strings.TrimSpace(name), "-"))
	compact := strings.NewReplacer("_", "", "-", "", ".", "", " ", "").Replace(n)
	for _, sub := range secretSubstrings {
		if strings.Contains(compact, sub) {
			return true
		}
	}
	if envStyleRE.MatchString(strings.TrimSpace(name)) {
		return true
	}
	switch compact {
	case "token", "authorization", "cookie", "pat", "pwd", "auth", "key", "oauthtoken", "ghtoken":
		return true
	}
	return strings.HasSuffix(compact, "token") && !strings.HasSuffix(compact, "maxtoken")
}

var knownPrefixRE = regexp.MustCompile(`^(?:` + tokenPrefixes + `)`)

var tokenCharsRE = regexp.MustCompile(`^[A-Za-z0-9_\-+=/.~]+$`)

// IsKnownToken reports whether a value has the form of the keys of a known
// service. In running text only that is sure enough: names and IDs look random too.
func IsKnownToken(v string) bool { return knownPrefixRE.MatchString(v) }

// LooksLikeSecretValue reports whether a bare value looks like a credential:
// a known token prefix, or a long high-entropy token.
func LooksLikeSecretValue(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return false
	}
	low := strings.ToLower(v)
	if strings.HasPrefix(low, "bearer ") || strings.HasPrefix(low, "basic ") || strings.HasPrefix(low, "token ") {
		return true
	}
	if knownPrefixRE.MatchString(v) {
		return true
	}
	if hexTokenRE.MatchString(v) || (len(v) == 40 && base64RE.MatchString(v) && charClasses(v) == 3) {
		return true
	}
	if len(v) >= 24 && tokenCharsRE.MatchString(v) && !looksLikePath(v) && hasRandomSegment(v) {
		if charClasses(v) >= 2 && entropy(v) >= 3.6 {
			return true
		}
	}
	return false
}

var (
	hexTokenRE  = regexp.MustCompile(`^(?:[0-9a-fA-F]{32,}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})$`)
	base64RE    = regexp.MustCompile(`^[A-Za-z0-9+/]+$`) // AWS secret keys: 40 characters, may contain '/'
	hostPathRE  = regexp.MustCompile(`^[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+(?::[0-9]+)?/`)
	shellFlagRE = regexp.MustCompile(`^(?:-[a-z]*c|(?i:/c|/k|-command))$`)
)

// charClasses counts which of lower case, upper case and digits v has.
func charClasses(v string) int {
	n := 0
	for _, set := range []string{"abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"} {
		if strings.ContainsAny(v, set) {
			n++
		}
	}
	return n
}

// hasRandomSegment reports whether some separator-delimited segment mixes
// letters and digits or is long: package specs and versions such as
// "mcp-server-postgres==0.3.1" are made of plain words and numbers, tokens
// are not.
func hasRandomSegment(v string) bool {
	for _, seg := range segmentRE.Split(v, -1) {
		if len(seg) >= 16 {
			return true
		}
		letters, digits := false, false
		for _, r := range seg {
			switch {
			case r >= '0' && r <= '9':
				digits = true
			default:
				letters = true
			}
		}
		if letters && digits {
			return true
		}
	}
	return false
}

var segmentRE = regexp.MustCompile(`[-_.=+~/]+`)

func looksLikePath(v string) bool {
	return strings.HasPrefix(v, "/") || strings.HasPrefix(v, "./") || strings.HasPrefix(v, "~") ||
		strings.Count(v, "/") >= 2 || strings.HasPrefix(v, "@") || strings.Contains(v, "\\")
}

func entropy(s string) float64 {
	counts := map[rune]float64{}
	for _, r := range s {
		counts[r]++
	}
	n := float64(len([]rune(s)))
	var h float64
	for _, c := range counts {
		p := c / n
		h -= p * math.Log2(p)
	}
	return h
}

var envAssignRE = regexp.MustCompile(`(?s)^([\p{L}_][\p{L}\p{N}_]*)=(.*)$`)

// Finding records what was removed (never the value itself).
type Finding struct {
	Index  int    // argument index, -1 when not applicable
	Name   string // flag, env var, query key or "userinfo"
	Source string // "arg" | "env_assign" | "url_userinfo" | "url_query" | "value"
}

// Args redacts a command-line argument vector. It handles:
//
//	--flag=value and --flag value where the flag names a secret,
//	-e/--env KEY=VALUE and bare KEY=VALUE assignments (values always dropped),
//	-H/--header "Name: value" (values always dropped),
//	URLs with credentials in userinfo or query,
//	bare values that look like tokens.
//
// progPasswordFlag maps programs to the short flag that carries a password.
// Generic short flags (-p is usually a port) are only treated as secret for
// these programs.
var progPasswordFlag = map[string]string{
	"mysql": "p", "mariadb": "p", "mysqldump": "p", "mysqladmin": "p", "mysqlsh": "p", "mariadb-dump": "p",
	"sshpass": "p", "redis-cli": "a", "valkey-cli": "a", "keydb-cli": "a",
	"mongo": "p", "mongosh": "p", "mongodump": "p", "mongorestore": "p", "mongoexport": "p", "mongoimport": "p",
	"sqlcmd": "P", "bcp": "P",
}

// attachedOnly are the programs whose "-p VALUE" (with a space) is not a password.
var attachedOnly = map[string]bool{"mysql": true, "mariadb": true, "mysqldump": true, "mysqladmin": true, "mysqlsh": true, "mariadb-dump": true}

// loginPrograms take the password as "login -p VALUE"; elsewhere their -p is a port.
var loginPrograms = map[string]bool{"docker": true, "podman": true, "nerdctl": true, "buildah": true, "skopeo": true, "helm": true, "oras": true, "crane": true, "az": true, "oc": true}

func programName(a string) string {
	if strings.HasPrefix(a, "-") {
		return ""
	}
	b := strings.ToLower(a)
	if i := strings.LastIndexAny(b, `/\`); i >= 0 {
		b = b[i+1:]
	}
	b = strings.TrimSuffix(b, ".exe")
	if progPasswordFlag[b] != "" || loginPrograms[b] {
		return b
	}
	return ""
}

func Args(args []string) ([]string, []Finding) {
	return argsDepth(args, 0)
}

func argsDepth(args []string, depth int) ([]string, []Finding) {
	out := make([]string, len(args))
	var finds []Finding
	nextSecret, nextEnv, nextHeader, nextUser := "", false, false, false
	prog, login := "", false
	for i, a := range args {
		if p := programName(a); p != "" {
			prog, login = p, false
		}
		login = login || (loginPrograms[prog] && a == "login")
		pf := progPasswordFlag[prog]
		if login {
			pf = "p"
		}
		if pf != "" && nextSecret == "" && !nextEnv && !nextHeader {
			// program-specific short password flags: mysql -pSECRET, sshpass -p SECRET, redis-cli -a SECRET
			if a == "-"+pf && !attachedOnly[prog] {
				out[i] = a
				nextSecret = "-" + pf
				continue
			}
			if strings.HasPrefix(a, "-"+pf) && len(a) > 2 && !strings.HasPrefix(a, "--") {
				out[i] = "-" + pf + Marker
				finds = append(finds, Finding{i, "-" + pf, "arg"})
				continue
			}
		}
		if nextUser {
			nextUser = false
			if v, ok := userPass(a); ok && !strings.HasPrefix(a, "-") {
				out[i] = v
				finds = append(finds, Finding{i, "user", "arg"})
				continue
			}
		}
		// Authorization: Bearer x, written as separate arguments
		if a == "Bearer" || a == "Basic" || a == "bearer" || (nextSecret != "" && strings.EqualFold(a, "basic")) {
			out[i], nextSecret = a, a
			continue
		}
		if nextSecret == "" && !nextEnv && !nextHeader && !strings.HasPrefix(a, "-") && strings.HasSuffix(a, ":") && IsSecretName(a[:len(a)-1]) {
			out[i], nextSecret = a, a
			continue
		}
		switch {
		case nextSecret != "" && strings.HasPrefix(a, "-") && len(a) > 1 && !(strings.HasPrefix(nextSecret, "--") && len(a) > 2 && a[1] != '-'):
			nextSecret = "" // the flag was boolean; process this one normally
		case nextSecret != "":
			out[i] = Marker
			finds = append(finds, Finding{i, nextSecret, "arg"})
			nextSecret = ""
			continue
		case (nextEnv || nextHeader) && strings.HasPrefix(a, "-") && len(a) > 1:
			nextEnv, nextHeader = false, false // missing value; treat as the next flag
		case nextEnv:
			nextEnv = false
			if m := envAssignRE.FindStringSubmatch(a); m != nil {
				out[i] = m[1] + "=" + Marker
				finds = append(finds, Finding{i, m[1], "env_assign"})
			} else {
				// "-e NAME" passes the host's value through: name only
				var f []Finding
				out[i], f = value(a, i)
				finds = append(finds, f...)
			}
			continue
		case nextHeader:
			nextHeader = false
			out[i], finds = header(a, i, finds)
			continue
		}
		if strings.HasPrefix(a, "-") {
			flag, val, hasVal := strings.Cut(a, "=")
			fl := strings.ToLower(strings.TrimLeft(flag, "-"))
			switch {
			case fl == "e" || fl == "env":
				if hasVal {
					if m := envAssignRE.FindStringSubmatch(val); m != nil {
						out[i] = flag + "=" + m[1] + "=" + Marker
						finds = append(finds, Finding{i, m[1], "env_assign"})
					} else {
						out[i] = a
					}
				} else {
					out[i] = a
					nextEnv = true
				}
				continue
			case fl == "h" || fl == "header" || fl == "headers":
				if hasVal {
					var h string
					h, finds = header(val, i, finds)
					out[i] = flag + "=" + h
				} else {
					out[i] = a
					nextHeader = true
				}
				continue
			case userFlags[fl]:
				if hasVal {
					if v, ok := userPass(val); ok {
						out[i] = flag + "=" + v
						finds = append(finds, Finding{i, flag, "arg"})
						continue
					}
				} else {
					out[i] = a
					nextUser = true
					continue
				}
			case strings.HasPrefix(a, "-e") && envAssignRE.MatchString(a[2:]): // docker run -eNAME=value
				out[i] = flag + "=" + Marker
				finds = append(finds, Finding{i, flag[2:], "env_assign"})
				continue
			case len(a) > 2 && (a[:2] == "-u" || a[:2] == "-U"): // curl -uuser:password
				if v, ok := userPass(a[2:]); ok {
					out[i] = a[:2] + v
					finds = append(finds, Finding{i, a[:2], "arg"})
					continue
				}
			case strings.HasPrefix(a, "-H") && strings.Contains(a, ":"): // curl -H"Name: value"
				var h string
				h, finds = header(a[2:], i, finds)
				out[i] = "-H" + h
				continue
			case IsSecretName(fl):
				if hasVal {
					out[i] = flag + "=" + Marker
					finds = append(finds, Finding{i, flag, "arg"})
				} else {
					out[i] = a
					nextSecret = flag
				}
				continue
			}
			if hasVal {
				v, f := value(val, i)
				out[i] = flag + "=" + v
				finds = append(finds, f...)
				continue
			}
			out[i] = a
			continue
		}
		if m := envAssignRE.FindStringSubmatch(a); m != nil && !strings.Contains(m[1], "/") {
			out[i] = m[1] + "=" + Marker
			finds = append(finds, Finding{i, m[1], "env_assign"})
			continue
		}
		v, f := value(a, i)
		out[i] = v
		finds = append(finds, f...)
	}
	// whole shell commands inside one argument (sh -c "...", cmd /c "...",
	// ssh host "...") are split into words and redacted the same way
	if depth < 3 {
		redacted := map[int]bool{}
		for _, f := range finds {
			redacted[f.Index] = true
		}
		for k := range out {
			if !strings.ContainsAny(args[k], " \t\r\n") {
				continue // not a command string
			}
			// Prefer the single-argument result when it already redacted
			// something (e.g. a header value), except for the command of a
			// shell, "sh -c 'NAME=secret cmd ...'", where it swallows the
			// whole command after the '='.
			if redacted[k] && !(k > 0 && shellFlagRE.MatchString(args[k-1]) && leadingAssignRE.MatchString(args[k])) {
				continue
			}
			// pass 1: shell-aware words (keeps quoted header values together);
			// pass 2: plain whitespace words over the result, so odd quoting
			// or escapes cannot hide a secret from the rules.
			cand, shellFinds := args[k], []Finding(nil)
			if words, ok := shellWords(args[k]); ok && len(words) >= 1 {
				if red, f := argsDepth(words, depth+1); len(f) > 0 {
					cand, shellFinds = strings.Join(red, " "), f
				}
			}
			if words := strings.Fields(cand); len(words) >= 1 {
				if red, f := argsDepth(words, depth+1); len(f) > 0 {
					cand, shellFinds = strings.Join(red, " "), append(shellFinds, f...)
				}
			}
			if len(shellFinds) > 0 {
				out[k] = cand
				for _, x := range shellFinds {
					finds = append(finds, Finding{k, x.Name, "shell_" + x.Source})
				}
			}
		}
	}
	if depth == 0 {
		for k := range out {
			var names []string
			out[k], names = text(out[k])
			for _, n := range names {
				finds = append(finds, Finding{k, n, "text"})
			}
		}
	}
	return out, finds
}

func header(h string, i int, finds []Finding) (string, []Finding) {
	name, _, ok := strings.Cut(h, ":")
	if !ok {
		return Marker, append(finds, Finding{i, "header", "arg"})
	}
	name = strings.TrimSpace(name)
	return name + ": " + Marker, append(finds, Finding{i, name, "arg"})
}

// value redacts a single bare value (URL or token-looking).
func value(v string, i int) (string, []Finding) {
	if strings.ContainsAny(v, " \t\r\n") {
		// several words in one argument: not a URL or a token. Args splits
		// it into words and checks each one.
		return v, nil
	}
	if strings.Contains(v, "://") {
		u, f := URL(v)
		for k := range f {
			f[k].Index = i
		}
		return u, f
	}
	if LooksLikeSecretValue(v) {
		return Marker, []Finding{{i, "value", "value"}}
	}
	if hostPathRE.MatchString(v) { // a URL without its scheme
		if p, changed := pathTokens(v); changed {
			return p, []Finding{{i, "path", "value"}}
		}
	}
	return v, nil
}

// pathTokens redacts the segments of a URL path that look like tokens, or
// that follow a segment naming one (/token/abc123).
func pathTokens(p string) (string, bool) {
	segs := strings.Split(p, "/")
	changed := false
	for k, s := range segs {
		if LooksLikeSecretValue(s) || (k > 0 && s != "REDACTED" && strings.ContainsAny(s, "0123456789") && IsSecretName(segs[k-1])) {
			segs[k], changed = "REDACTED", true
		}
	}
	return strings.Join(segs, "/"), changed
}

// Value redacts a single free-standing string value.
func Value(v string) string { r, _ := value(v, -1); r, _ = text(r); return r }

// URL strips userinfo and all query and fragment values from a URL, keeping
// the scheme, host, port, path and query key names. Path segments that look
// like tokens are redacted too. Unparseable input is fully redacted.
func URL(raw string) (string, []Finding) {
	raw = strings.TrimSpace(raw)
	if strings.ContainsAny(raw, " \t\r\n") {
		// a real URL has no whitespace; parsing one that does can hide
		// credentials in the path or opaque part, so redact it whole
		return Marker, []Finding{{-1, "url", "value"}}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		if LooksLikeSecretValue(raw) || strings.Contains(raw, "@") || strings.Contains(raw, "?") {
			return Marker, []Finding{{-1, "url", "value"}}
		}
		return raw, nil
	}
	if u.Opaque != "" && strings.ContainsAny(u.Opaque, "@/:") {
		// "scheme:opaque" forms (or text that merely parses as one, like
		// "A: https://u:p@h") hide userinfo from the parser: redact whole
		if LooksLikeSecretValue(u.Opaque) || strings.Contains(u.Opaque, "@") || strings.Contains(u.Opaque, "://") || strings.Contains(u.Opaque, "?") {
			return Marker, []Finding{{-1, "url", "value"}}
		}
	}
	var finds []Finding
	if u.User != nil {
		u.User = nil
		finds = append(finds, Finding{-1, "userinfo", "url_userinfo"})
	}
	if u.RawQuery != "" {
		q, _ := url.ParseQuery(u.RawQuery)
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			if !queryKeyRE.MatchString(k) || LooksLikeSecretValue(k) {
				// a "key" that is not a plain parameter name can be a
				// value in disguise (e.g. "?token" or mangled text)
				parts = append(parts, Marker)
				finds = append(finds, Finding{-1, "query", "url_query"})
				continue
			}
			parts = append(parts, url.QueryEscape(k)+"="+Marker)
			finds = append(finds, Finding{-1, k, "url_query"})
		}
		u.RawQuery = strings.Join(parts, "&")
	}
	if u.Fragment != "" {
		u.Fragment = ""
		u.RawFragment = ""
		finds = append(finds, Finding{-1, "fragment", "url_query"})
	}
	if p, changed := pathTokens(u.Path); changed {
		u.Path = p
		u.RawPath = ""
		finds = append(finds, Finding{-1, "path", "value"})
	}
	s, names := text(strings.ReplaceAll(u.String(), "%3Credacted%3E", Marker))
	for _, n := range names { // e.g. "https://host/db;password=x"
		finds = append(finds, Finding{-1, n, "value"})
	}
	return s, finds
}

// ValueRef returns the name of the variable a config value refers to, if the
// value is purely a reference such as ${VAR}, $VAR, ${env:VAR} or
// ${input:id}. Such references carry no secret themselves. The forms without
// braces must be upper case: "$hunter2" is a password that starts with "$".
func ValueRef(v string) string {
	if m := refRE.FindStringSubmatch(strings.TrimSpace(v)); m != nil {
		for _, g := range m[1:] {
			if g != "" {
				return g
			}
		}
	}
	return ""
}

var refRE = regexp.MustCompile(`^(?:\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Z_][A-Z0-9_]*)|\$\{(input:[A-Za-z0-9_.\-]+)\}|%([A-Z_][A-Z0-9_]*)%|\{env:([A-Za-z_][A-Za-z0-9_]*)\})$`)

// queryKeyRE matches plausible URL query parameter names.
var queryKeyRE = regexp.MustCompile(`^[A-Za-z0-9_.\-\[\]]{1,64}$`)

var leadingAssignRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=[^ \t]*[ \t]+[^ \t]`)

// shellWords splits a POSIX-ish command string into words, honouring single
// and double quotes and backslash escapes. It reports false for unbalanced
// quotes, in which case the caller falls back to whitespace splitting.
func shellWords(s string) ([]string, bool) {
	var words []string
	var cur strings.Builder
	inWord := false
	var quote rune
	esc := false
	for _, r := range s {
		switch {
		case esc:
			cur.WriteRune(r)
			esc = false
		case r == '\\' && quote != '\'':
			esc, inWord = true, true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, inWord = r, true
		case r == ' ' || r == '\t' || r == '\n':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteRune(r)
			inWord = true
		}
	}
	if quote != 0 {
		return nil, false
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words, true
}
