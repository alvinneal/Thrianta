package watch

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file splits the text of a program into words, texts and signs. It knows
// just enough of Python, JavaScript, Ruby, Perl and PHP for the rules in code.go.

type token struct {
	kind byte   // 'a' name, such as os.system; 's' text; 'c' text that a shell runs; 0 sign or new line
	text string // of a text: without quotes, and with holes for what is put in
}

// A hole in a text is the name of a variable between these marks, or nothing.
const hole, holeEnd = "\uE010", "\uE011"

var languages = map[string]string{"python": "py", "node": "js", "deno": "js", "bun": "js", "ruby": "rb", "perl": "pl", "php": "php"}

func isName(c rune) bool { return c == '_' || c == '$' || unicode.IsLetter(c) || unicode.IsDigit(c) }

func lex(s, lang string) (out []token) {
	last := func() token {
		if len(out) == 0 {
			return token{}
		}
		return out[len(out)-1]
	}
	line := func() { // up to the end of the line
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			s = s[i:]
		} else {
			s = ""
		}
	}
	for s != "" {
		c, n := utf8.DecodeRuneInString(s)
		switch {
		case c == '\n':
			out, s = append(out, token{0, "\n"}), s[1:]
		case c == '\\' && strings.HasPrefix(s, "\\\n"):
			s = s[2:]
		case unicode.IsSpace(c):
			s = s[n:]
		case c == '#' && lang != "js", strings.HasPrefix(s, "//") && (lang == "js" || lang == "php"), strings.HasPrefix(s, "#!"):
			line()
		case strings.HasPrefix(s, "/*") && (lang == "js" || lang == "php"):
			if i := strings.Index(s[2:], "*/"); i >= 0 {
				s = s[i+4:]
			} else {
				s = ""
			}
		case lang == "py" && (strings.HasPrefix(s, `"""`) || strings.HasPrefix(s, "'''")):
			prefix := pyPrefix(&out)
			var t string
			t, s = quoted(s[3:], s[:3], lang, prefix)
			out = append(out, token{'s', t})
		case c == '\'' || c == '"' || c == '`':
			prefix := ""
			if lang == "py" {
				prefix = pyPrefix(&out)
			} else if c == '\'' {
				prefix = "'"
			} else if c == '`' || lang != "js" {
				prefix = "f"
			}
			kind := byte('s')
			if c == '`' && lang != "js" {
				kind = 'c'
			}
			var t string
			t, s = quoted(s[1:], s[:1], lang, prefix)
			out = append(out, token{kind, t})
		case c == '/' && lang != "py" && last().kind == 0 && last().text != ")" && last().text != "]" && last().text != "}":
			s = pattern(s)
			out = append(out, token{0, "/"}) // a search pattern
		case (lang == "rb" && strings.HasPrefix(s, "%x") || (lang == "pl" || lang == "rb") && strings.HasPrefix(s, "qx")) && len(s) > 2 && strings.ContainsRune("({[|/!", rune(s[2])):
			end := map[byte]string{'(': ")", '{': "}", '[': "]"}[s[2]]
			if end == "" {
				end = s[2:3]
			}
			var t string
			t, s = quoted(s[3:], end, lang, "f")
			out = append(out, token{'c', t})
		case isName(c):
			i := strings.IndexFunc(s, func(r rune) bool { return !isName(r) })
			if i < 0 {
				i = len(s)
			}
			t := s[:i]
			s = s[i:]
			// os.system, Net::HTTP and "fs?.rmSync" are one name; after a bracket it is ".read".
			if l := len(out); l > 0 && out[l-1].kind == 0 && out[l-1].text == "." {
				out = out[:l-1]
				if l > 1 && out[l-2].kind == 'a' {
					out[l-2].text += "." + t
				} else {
					out = append(out, token{'a', "." + t})
				}
			} else {
				out = append(out, token{'a', t})
			}
		case strings.HasPrefix(s, "::") || strings.HasPrefix(s, "?.") || strings.HasPrefix(s, "->"):
			out, s = append(out, token{0, "."}), s[2:]
		case strings.HasPrefix(s, "=>"), strings.HasPrefix(s, "=="), strings.HasPrefix(s, "!="), strings.HasPrefix(s, "<="), strings.HasPrefix(s, ">="), strings.HasPrefix(s, "+="), strings.HasPrefix(s, ":="):
			out, s = append(out, token{0, s[:2]}), s[2:]
		default:
			out, s = append(out, token{0, s[:n]}), s[n:]
		}
	}
	return out
}

// pyPrefix takes the letters before a text in Python, such as rb or f.
func pyPrefix(out *[]token) string {
	if l := len(*out); l > 0 {
		t := (*out)[l-1]
		if p := strings.ToLower(t.text); t.kind == 'a' && len(p) <= 2 && strings.Trim(p, "rbfu") == "" {
			*out = (*out)[:l-1]
			return p
		}
	}
	return ""
}

func pattern(s string) string {
	set := false
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '[':
			set = true
		case ']':
			set = false
		case '\n':
			return s[1:] // a division after all
		case '/':
			if !set {
				return strings.TrimLeft(s[i+1:], "dgimsuvyx")
			}
		}
	}
	return s[1:]
}

// quoted returns a text up to its end, and what comes after it. how has "f" if
// variables are put in, and "r" or "'" if a backslash stays.
func quoted(s, end, lang, how string) (text, rest string) {
	var b strings.Builder
	put := strings.Contains(how, "f")
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case strings.HasPrefix(s[i:], end):
			return b.String(), s[i+len(end):]
		case c == '\n' && len(end) == 1 && lang == "py":
			return b.String(), s[i:] // it never ended
		case c == '\\' && i+1 < len(s):
			i = escaped(&b, s, i+1, strings.ContainsAny(how, "r'"))
		case put && (lang == "py" && c == '{' || lang == "js" && strings.HasPrefix(s[i:], "${") || lang == "rb" && strings.HasPrefix(s[i:], "#{") || lang == "php" && strings.HasPrefix(s[i:], "{$")):
			if lang == "py" && strings.HasPrefix(s[i:], "{{") {
				b.WriteByte('{')
				i += 2
				continue
			}
			j, depth := i, 0
			for ; j < len(s); j++ {
				if s[j] == '{' {
					depth++
				} else if s[j] == '}' {
					if depth--; depth == 0 {
						break
					}
				}
			}
			b.WriteString(hole + strings.Trim(strings.TrimLeft(s[i:min(j, len(s))], "#${"), " ") + holeEnd)
			i = j + 1
		case put && (lang == "pl" || lang == "php") && c == '$' && i+1 < len(s) && isName(rune(s[i+1])):
			j := i + 1
			for j < len(s) && s[j] != '$' && isName(rune(s[j])) {
				j++
			}
			b.WriteString(hole + s[i:j] + holeEnd)
			i = j
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String(), ""
}

func escaped(b *strings.Builder, s string, i int, raw bool) int {
	c := s[i]
	digits := map[byte]int{'x': 2, 'u': 4}[c]
	switch {
	case raw:
		if c != '\'' && c != '"' && c != '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	case digits > 0:
		n, j := rune(0), i+1
		for ; j < len(s) && j <= i+digits; j++ {
			d := strings.IndexByte("0123456789abcdef", s[j]|0x20)
			if d < 0 {
				break
			}
			n = n<<4 | rune(d)
		}
		b.WriteRune(n)
		return j
	case c == 'n':
		b.WriteByte('\n')
	case c == 't':
		b.WriteByte('\t')
	case c == '\n':
	default:
		b.WriteByte(c)
	}
	return i + 1
}
