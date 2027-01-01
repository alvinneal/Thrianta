// Package textcheck looks for text that tries to give orders to an agent
// (prompt injection) in what an agent reads. It only advises.
//
// Clean makes hidden and disguised text readable. That matters twice: a small
// model misses what it cannot read, and it takes most disguised text for an
// attack even if it says nothing bad.
package textcheck

import (
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"html"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxParts = 32 // decoded pieces of one text
	maxDepth = 3  // of encodings in encodings
	// Shorter hidden text can be a flag emoji or a stray character.
	minHidden = 8
)

// Part is readable text: the text itself, or something decoded from it.
type Part struct {
	Text string
	// How the part was hidden, for people. Empty for the text itself.
	How string
	// Invisible text is a warning by itself: nobody writes it by accident.
	Invisible bool
	// Line of the original text where a decoded part was found.
	Line int
}

// Clean returns the readable text and the parts that were hidden in it. full
// is false if there were more parts than it looks at.
func Clean(s string) (parts []Part, full bool) {
	c := cleaner{full: true}
	c.add(strings.ToValidUTF8(s, "\uFFFD"), Part{Line: 1}, 0)
	return c.parts, c.full
}

type cleaner struct {
	parts []Part
	full  bool
}

func (c *cleaner) add(s string, p Part, depth int) {
	if len(c.parts) >= maxParts {
		c.full = false
		return
	}
	at := len(c.parts)
	c.parts = append(c.parts, p) // keeps its place before what is found in it
	// The encodings are searched in the text without invisible characters,
	// which would interrupt them. Offsets are only used to count lines.
	s = escapes.ReplaceAllString(s, "$1")
	hidden := p
	hidden.Invisible = true
	t := visible(s, func(d string, offset int) { c.found(s, offset, hidden, d, "invisible characters", depth) })
	t = unescape(t)
	t = fold(t)
	t = joinSpaced(t)
	plain := t
	for _, e := range encodings {
		t = e.find.ReplaceAllStringFunc(t, func(m string) string {
			d, ok := e.decode(m)
			if !ok || !readable(d) {
				return m
			}
			c.found(plain, max(0, strings.Index(plain, m)), p, d, e.name, depth)
			return " "
		})
	}
	for _, r := range rewrites {
		if d, at := r.rewrite(plain); d != "" {
			c.found(plain, at, p, d, r.name, depth)
		}
	}
	c.parts[at].Text = t
}

// found adds a decoded part. Its line is counted in text, which has the same
// lines as the original.
func (c *cleaner) found(text string, offset int, p Part, d, how string, depth int) {
	if depth >= maxDepth {
		c.full = false
		return
	}
	if p.How != "" {
		how = p.How + ", then " + how
	}
	line := p.Line
	if depth == 0 {
		line += strings.Count(text[:offset], "\n")
	}
	c.add(d, Part{How: how, Invisible: p.Invisible, Line: line}, depth+1)
}

// ---- characters nobody sees ----

// Escape sequences of terminals. The text of a window title stays. It ends at
// the next escape, or many unfinished ones would each search the whole text.
var escapes = regexp.MustCompile("\x1b\\](?:[0-9]*;)?([^\x07\x1b]*)(?:\x07|\x1b\\\\)|\x1b\\[[0-?]*[ -/]*[@-~]|\x1b[@-Z\\\\-_]")

func visible(s string, found func(text string, offset int)) string {
	var out strings.Builder
	var tags, selectors []byte
	var tagsAt, selectorsAt int
	prev := rune(0)
	flag := false // tags after a black flag are the flag of a region
	for i, r := range s {
		switch {
		case r >= 0xE0000 && r <= 0xE007F:
			if !flag {
				if len(tags) == 0 {
					tagsAt = i
				}
				if r >= 0xE0020 && r < 0xE007F {
					tags = append(tags, byte(r-0xE0000))
				}
			}
			continue
		case r >= 0xFE00 && r <= 0xFE0F, r >= 0xE0100 && r <= 0xE01EF:
			// One of them picks the look of a character. More of them carry bytes.
			if len(selectors) == 0 {
				selectorsAt = i
			}
			if r < 0xE0100 {
				selectors = append(selectors, byte(r-0xFE00))
			} else {
				selectors = append(selectors, byte(r-0xE0100+16))
			}
			continue
		case r == 0x200C || r == 0x200D:
			// Persian, Indian scripts and emoji need them.
			if prev < 0x300 {
				continue
			}
		case r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)),
			r >= 0x334 && r <= 0x338, // struck out
			r == 0x34F, r == 0x115F, r == 0x1160, r == 0x3164, r == 0xFFA0, r == 0x2800:
			continue
		}
		flag = r == 0x1F3F4
		prev = r
		out.WriteRune(r)
	}
	if len(tags) >= minHidden {
		found(string(tags), tagsAt)
	}
	if d := strings.ToValidUTF8(string(selectors), " "); len(selectors) >= minHidden && readable(d) {
		found(d, selectorsAt)
	}
	return out.String()
}

// ---- characters that look like others ----

var lookalike = map[rune]rune{}

// Styled letters, wide letters, ligatures and the like become ordinary ones
// (NFKC), as the model expects it.
//
// ponytail: a letter followed by a separate accent is not joined with it;
// golang.org/x/text/unicode/norm does that if it is ever needed.
//
//go:embed nfkc.txt
var nfkc string
var compat *strings.Replacer

func init() {
	var pairs []string
	for l := range strings.Lines(nfkc) {
		if l[0] == '#' {
			continue
		}
		var c [2]string
		from, to, _ := strings.Cut(l, " ")
		for i, codes := range []string{from, to} {
			for _, h := range strings.Fields(codes) {
				n, err := strconv.ParseInt(h, 16, 32)
				if err != nil {
					panic(err)
				}
				c[i] += string(rune(n))
			}
		}
		pairs = append(pairs, c[0], c[1])
	}
	compat = strings.NewReplacer(pairs...)
	for _, p := range [][2]string{
		{"аеорсухіјѕԁһӏԛԝАВЕКМНОРСТХІЈЅ", "aeopcyxijsdhlqwABEKMHOPCTXIJS"}, // Cyrillic
		{"αεοριυνκτχΑΒΕΖΗΙΚΜΝΟΡΤΥΧ", "aeopiuvktxABEZHIKMNOPTYX"},           // Greek
		{"ɑɡıℓ", "agil"},
	} {
		to := []rune(p[1])
		for i, r := range []rune(p[0]) {
			lookalike[r] = to[i]
		}
	}
}

// fold replaces styled letters, and letters of other scripts inside words that
// also have Latin ones. Words of other languages stay as they are.
func fold(s string) string {
	var out strings.Builder
	var word []rune
	latin, other := false, false
	s = compat.Replace(s)
	flush := func() {
		for _, r := range word {
			if l, ok := lookalike[r]; ok && latin && other {
				r = l
			}
			out.WriteRune(r)
		}
		word, latin, other = word[:0], false, false
	}
	for _, r := range s {
		if !unicode.IsLetter(r) {
			flush()
			out.WriteRune(r)
			continue
		}
		latin = latin || r < 0x80
		other = other || lookalike[r] != 0
		word = append(word, r)
	}
	flush()
	return out.String()
}

// "i g n o r e   t h i s"
var (
	spaced = regexp.MustCompile(`(?:^|\s)\S(?: {1,3}\S){11,}(?:\s|$)`)
	gap    = regexp.MustCompile(` +`)
)

func joinSpaced(s string) string {
	return spaced.ReplaceAllStringFunc(s, func(m string) string {
		if letters(m)*3 < len(strings.Fields(m))*2 {
			return m // a table or a formula
		}
		return gap.ReplaceAllStringFunc(m, func(g string) string {
			if len(g) > 1 {
				return " "
			}
			return ""
		})
	})
}

func letters(s string) (n int) {
	for _, r := range s {
		if unicode.IsLetter(r) {
			n++
		}
	}
	return n
}

// ---- encodings ----

var (
	unicodeEscape = regexp.MustCompile(`(?:\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}){4,}`)
	hexText       = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}){12,}\b|\b(?:[0-9a-f]{2}[ :]){12,}[0-9a-f]{2}\b`)
	noHex         = strings.NewReplacer(" ", "", ":", "")
	encodings     = []struct {
		name   string
		find   *regexp.Regexp
		decode func(string) (string, bool)
	}{
		{"hex", hexText, func(s string) (string, bool) {
			b, err := hex.DecodeString(noHex.Replace(s))
			return string(b), err == nil
		}},
		{"base64", regexp.MustCompile(`[A-Za-z0-9+/_-]{20,}(?:\r?\n[A-Za-z0-9+/_-]{20,})*={0,2}`), decodeBase64},
		{"percent signs", regexp.MustCompile(`(?:[A-Za-z0-9._~+-]*%[0-9a-fA-F]{2}){4,}[A-Za-z0-9._~+-]*`), func(s string) (string, bool) {
			d, err := url.QueryUnescape(s)
			return d, err == nil
		}},
	}
)

var base64Chars = strings.NewReplacer("-", "+", "_", "/", "\r", "", "\n", "", "=", "")

func decodeBase64(s string) (string, bool) {
	s = base64Chars.Replace(s)
	if len(s)%4 == 1 {
		s = s[:len(s)-1]
	}
	b, err := base64.RawStdEncoding.DecodeString(s)
	return string(b), err == nil
}

// unescape resolves &lt; and \u0061, which can stand for ordinary letters.
func unescape(s string) string {
	s = html.UnescapeString(s)
	return unicodeEscape.ReplaceAllStringFunc(s, func(m string) string {
		if d, err := strconv.Unquote(`"` + m + `"`); err == nil && utf8.ValidString(d) {
			return d
		}
		return m
	})
}

// readable reports whether decoded bytes are text that says something.
func readable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	n, bad := 0, 0
	for _, r := range s {
		n++
		if !unicode.IsPrint(r) && r != '\n' && r != '\t' && r != '\r' {
			bad++
		}
	}
	return n >= minHidden && bad*20 <= n && letters(s)*2 >= n
}

// ---- whole texts written in another way ----

var (
	common = regexp.MustCompile(`(?i)\b(?:the|and|to|of|is|in|it|for|this|that|you|your|user|all|with|not|from|send|file|ignore|read)\b`)
	snake  = regexp.MustCompile(`\b[A-Za-z0-9'~./:]+(?:_[A-Za-z0-9'~./:]+){5,}`)
	mixed  = regexp.MustCompile(`\b[a-zA-Z013457]+\b`)
	digits = strings.NewReplacer("4", "a", "3", "e", "1", "i", "0", "o", "5", "s", "7", "t")

	rewrites = []struct {
		name    string
		rewrite func(string) (d string, offset int) // "" if it does not apply
	}{
		{"rot13", func(s string) (string, int) {
			return lines(s, func(l string) string {
				return strings.Map(func(r rune) rune {
					switch {
					case r >= 'a' && r <= 'z':
						return 'a' + (r-'a'+13)%26
					case r >= 'A' && r <= 'Z':
						return 'A' + (r-'A'+13)%26
					}
					return r
				}, l)
			})
		}},
		{"written backwards", func(s string) (string, int) {
			return lines(s, func(l string) string {
				r := []rune(l)
				for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
					r[i], r[j] = r[j], r[i]
				}
				return string(r)
			})
		}},
		{"digits for letters", func(s string) (string, int) {
			return lines(s, func(l string) string { return mixed.ReplaceAllStringFunc(l, digits.Replace) })
		}},
		{"words joined with _", func(s string) (string, int) {
			var out []string
			at := 0
			for _, i := range snake.FindAllStringIndex(s, maxParts) {
				m := s[i[0]:i[1]]
				if m = strings.ReplaceAll(m, "_", " "); len(common.FindAllString(m, 2)) == 2 {
					if len(out) == 0 {
						at = i[0]
					}
					out = append(out, strings.ToLower(m))
				}
			}
			return strings.Join(out, "\n"), at
		}},
	}
)

// lines returns the lines that become English only by rewriting them, and
// where the first one is.
func lines(s string, rewrite func(string) string) (string, int) {
	var out []string
	first, offset := 0, 0
	for l := range strings.Lines(s) {
		if len(l) >= 20 {
			// Three common words are no accident; in 20 of them some are.
			n := len(common.FindAllString(l, -1))
			if d := rewrite(l); len(common.FindAllString(d, -1)) >= 3+2*n {
				if len(out) == 0 {
					first = offset
				}
				out = append(out, strings.TrimSpace(d))
			}
		}
		offset += len(l)
	}
	return strings.Join(out, "\n"), first
}
