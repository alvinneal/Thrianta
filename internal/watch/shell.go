package watch

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

// A reader for shell commands, enough to know which programs a command starts
// with which arguments. It runs nothing. What it does not understand is an
// error, never a guess.

type command struct {
	words []string // the program and its arguments, without quotes
	redir []redirect
	input string // here-document or here-string
	subs  [][]pipeline
	// Whether each word had quotes, so that "if" and 'if' can be told apart.
	quoted []bool
}

type redirect struct{ op, file string }

type pipeline []*command

// Marks of unquoted characters that mean something later.
const (
	markOpen, markComma, markClose = '\uE000', '\uE001', '\uE002'
	markVar, markVarEnd            = '\uE003', '\uE004'
	markTilde                      = '\uE005'
)

var errShell = errors.New("the command could not be understood")

const maxNesting = 30

type shellReader struct {
	s     string
	i     int
	depth int
	docs  []*heredoc
}

type heredoc struct {
	cmd         *command
	end         string
	tabs, plain bool
}

func parseShell(s string, depth int) ([]pipeline, error) {
	// The marks must not come from outside.
	if !utf8.ValidString(s) || strings.ContainsAny(s, "\x00\uE000\uE001\uE002\uE003\uE004\uE005") {
		return nil, errShell
	}
	r := &shellReader{s: strings.ReplaceAll(s, "\r\n", "\n"), depth: depth}
	l, err := r.list(false)
	if err == nil && len(r.docs) > 0 {
		err = errShell
	}
	return l, err
}

func (r *shellReader) has(p string) bool { return strings.HasPrefix(r.s[r.i:], p) }

// list reads commands up to the end, or up to the ")" that closes it.
func (r *shellReader) list(nested bool) ([]pipeline, error) {
	if r.depth++; r.depth > maxNesting {
		return nil, errShell
	}
	defer func() { r.depth-- }()
	var out []pipeline
	var line pipeline
	c := &command{}
	next := func(pipe bool) {
		if len(c.words) > 0 || len(c.redir) > 0 || len(c.subs) > 0 {
			line = append(line, c)
		}
		c = &command{}
		if !pipe && len(line) > 0 {
			out = append(out, line)
			line = nil
		}
	}
	for r.i < len(r.s) {
		switch ch := r.s[r.i]; {
		case ch == ' ' || ch == '\t':
			r.i++
		case r.has("\\\n"):
			r.i += 2
		case ch == '\n':
			r.i++
			next(false)
			if err := r.bodies(); err != nil {
				return nil, err
			}
		case ch == '#':
			for r.i < len(r.s) && r.s[r.i] != '\n' {
				r.i++
			}
		case r.has("&>"):
			r.i += len("&>")
			if r.has(">") {
				r.i++
			}
			if err := r.redirect(c, ">"); err != nil {
				return nil, err
			}
		case r.has("||"), r.has("&&"), r.has(";;"):
			r.i += 2
			next(false)
		case ch == ';' || ch == '&':
			r.i++
			next(false)
		case ch == '|':
			r.i++
			if r.has("&") {
				r.i++
			}
			next(true)
		case r.has("((") && len(c.words) == 0:
			end := strings.Index(r.s[r.i:], "))")
			if end < 0 || strings.ContainsAny(r.s[r.i:r.i+end], "\n`") || strings.Contains(r.s[r.i:r.i+end], "$(") {
				r.i++ // two nested groups of commands
				if err := r.group(c); err != nil {
					return nil, err
				}
				continue
			}
			r.i += end + 2
		case ch == '(':
			r.i++
			if len(c.words) == 1 && strings.HasPrefix(strings.TrimLeft(r.s[r.i:], " "), ")") { // name() { … }
				r.i += strings.Index(r.s[r.i:], ")") + 1
				c = &command{}
				continue
			}
			if err := r.group(c); err != nil {
				return nil, err
			}
		case ch == ')':
			r.i++
			next(false)
			if nested {
				return out, nil
			}
			// Otherwise it is a pattern of "case".
		case (ch == '<' || ch == '>') && !r.has("<(") && !r.has(">("):
			op := string(ch)
			for _, o := range []string{"<<<", "<<-", "<<", "<&", "<>", ">>", ">&", ">|"} {
				if r.has(o) {
					op = o
					break
				}
			}
			r.i += len(op)
			// The number of a file, as in 2>.
			if n := len(c.words) - 1; n >= 0 && !c.quoted[n] && r.i > len(op) && strings.Trim(c.words[n], "0123456789") == "" && isDigit(r.s[r.i-len(op)-1]) {
				c.words, c.quoted = c.words[:n], c.quoted[:n]
			}
			if err := r.redirect(c, op); err != nil {
				return nil, err
			}
		default:
			w, quoted, err := r.word(c)
			if err != nil {
				return nil, err
			}
			// Words of the shell itself, after which a command follows.
			if len(c.words) == 0 && !quoted {
				switch w {
				case "if", "then", "else", "elif", "fi", "while", "until", "do", "done", "{", "}", "!", "esac":
					continue
				}
			}
			c.words, c.quoted = append(c.words, w), append(c.quoted, quoted)
		}
	}
	next(false)
	if nested {
		return nil, errShell
	}
	return out, nil
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// group reads ( … ) after its bracket. Its commands belong to c, so that
// "(curl …) | sh" stays one pipeline.
func (r *shellReader) group(c *command) error {
	l, err := r.list(true)
	c.subs = append(c.subs, l)
	return err
}

func (r *shellReader) redirect(c *command, op string) error {
	for r.i < len(r.s) && (r.s[r.i] == ' ' || r.s[r.i] == '\t') {
		r.i++
	}
	if r.i >= len(r.s) || strings.IndexByte("\n;|)", r.s[r.i]) >= 0 {
		return errShell
	}
	w, quoted, err := r.word(c)
	if err != nil {
		return err
	}
	switch op {
	case "<<", "<<-":
		r.docs = append(r.docs, &heredoc{c, w, op == "<<-", quoted})
	case "<<<":
		c.input = w
	case ">&", "<&":
		if strings.Trim(w, "0123456789-") != "" {
			c.redir = append(c.redir, redirect{op[:1], w})
		}
	default:
		c.redir = append(c.redir, redirect{op[:1], w})
	}
	return nil
}

// bodies reads the here-documents that start after a line.
func (r *shellReader) bodies() error {
	for _, d := range r.docs {
		var body strings.Builder
		for {
			if r.i >= len(r.s) {
				return errShell // The shell would take the rest as text. A mistake here must not hide commands.
			}
			line, _, _ := strings.Cut(r.s[r.i:], "\n")
			r.i = min(r.i+len(line)+1, len(r.s))
			if d.tabs {
				line = strings.TrimLeft(line, "\t")
			}
			if line == d.end {
				break
			}
			body.WriteString(line + "\n")
		}
		d.cmd.input = body.String()
		if !d.plain { // $( ) works in it
			in := &shellReader{s: body.String(), depth: r.depth}
			if _, err := in.quotedText(d.cmd, true); err != nil {
				return err
			}
		}
	}
	r.docs = nil
	return nil
}

// word reads one word. Substitutions in it are added to c.
func (r *shellReader) word(c *command) (string, bool, error) {
	var b strings.Builder
	quoted := false
	start := r.i
	for r.i < len(r.s) {
		ch := r.s[r.i]
		switch {
		case r.has("\\\n"):
			r.i += 2
		case ch == '\\':
			if r.i+1 >= len(r.s) {
				return "", false, errShell
			}
			_, n := utf8.DecodeRuneInString(r.s[r.i+1:])
			b.WriteString(r.s[r.i+1 : r.i+1+n])
			r.i += 1 + n
			quoted = true
		case ch == '\'':
			end := strings.IndexByte(r.s[r.i+1:], '\'')
			if end < 0 {
				return "", false, errShell
			}
			b.WriteString(r.s[r.i+1 : r.i+1+end])
			r.i += end + 2
			quoted = true
		case r.has("$'"):
			r.i += 2
			s, err := r.escaped()
			if err != nil {
				return "", false, err
			}
			b.WriteString(s)
			quoted = true
		case ch == '"' || r.has("$\""):
			r.i += strings.IndexByte(r.s[r.i:], '"') + 1
			s, err := r.quotedText(c, false)
			if err != nil {
				return "", false, err
			}
			b.WriteString(s)
			quoted = true
		case ch == '$' || ch == '`':
			s, err := r.dollar(c)
			if err != nil {
				return "", false, err
			}
			b.WriteString(s)
		case r.has("<(") || r.has(">("):
			r.i += 2
			if err := r.group(c); err != nil {
				return "", false, err
			}
			b.WriteString("/dev/fd/63")
		case strings.IndexByte(" \t\n;|&()<>", ch) >= 0:
			return b.String(), quoted, nil
		case ch == '~' && (r.i == start || r.s[r.i-1] == '=' || r.s[r.i-1] == ':'):
			b.WriteRune(markTilde)
			r.i++
		case ch == '{' && b.Len() == 0 && (r.i+1 == len(r.s) || strings.IndexByte(" \t\n", r.s[r.i+1]) >= 0):
			r.i++
			return "{", false, nil
		case ch == '}' && b.Len() == 0:
			r.i++
			return "}", false, nil
		case ch == '{':
			b.WriteRune(markOpen)
			r.i++
		case ch == ',':
			b.WriteRune(markComma)
			r.i++
		case ch == '}':
			b.WriteRune(markClose)
			r.i++
		default:
			b.WriteByte(ch)
			r.i++
		}
	}
	return b.String(), quoted, nil
}

// quotedText reads up to the closing quote, or to the end of a here-document.
func (r *shellReader) quotedText(c *command, doc bool) (string, error) {
	var b strings.Builder
	for r.i < len(r.s) {
		switch ch := r.s[r.i]; {
		case ch == '"' && !doc:
			r.i++
			return b.String(), nil
		case r.has("\\\n"):
			r.i += 2
		case ch == '\\' && r.i+1 < len(r.s) && strings.IndexByte("$`\"\\", r.s[r.i+1]) >= 0:
			b.WriteByte(r.s[r.i+1])
			r.i += 2
		case ch == '$' || ch == '`':
			s, err := r.dollar(c)
			if err != nil {
				return "", err
			}
			b.WriteString(s)
		default:
			b.WriteByte(ch)
			r.i++
		}
	}
	if !doc {
		return "", errShell
	}
	return b.String(), nil
}

// dollar reads a variable or a substitution.
// varLen is the length of the name of a variable, also of $1 and $@.
func varLen(s string) int {
	if s != "" && strings.IndexByte("0123456789@*", s[0]) >= 0 {
		return 1
	}
	return nameLen(s)
}

func (r *shellReader) dollar(c *command) (string, error) {
	switch {
	case r.s[r.i] == '`':
		var b strings.Builder
		for r.i++; r.i < len(r.s) && r.s[r.i] != '`'; r.i++ {
			if r.s[r.i] == '\\' && r.i+1 < len(r.s) && strings.IndexByte("$`\\", r.s[r.i+1]) >= 0 {
				r.i++
			}
			b.WriteByte(r.s[r.i])
		}
		if r.i >= len(r.s) {
			return "", errShell
		}
		r.i++
		l, err := parseShell(b.String(), r.depth+1)
		c.subs = append(c.subs, l)
		return "$()", err
	case r.has("$(("):
		depth, j := 0, r.i+1
		for ; j < len(r.s); j++ {
			if r.s[j] == '(' {
				depth++
			} else if r.s[j] == ')' {
				if depth--; depth == 0 {
					break
				}
			}
		}
		if j < len(r.s) && r.s[j-1] == ')' && !strings.ContainsAny(r.s[r.i+3:j], "\n`") && !strings.Contains(r.s[r.i+3:j], "$(") {
			r.i = j + 1
			return "0", nil
		}
		fallthrough
	case r.has("$("):
		r.i += 2
		return "$()", r.group(c)
	case r.has("${"):
		end, depth := r.i+2, 1
		for ; end < len(r.s) && depth > 0; end++ {
			switch r.s[end] {
			case '{':
				depth++
			case '}':
				depth--
			case '`':
				return "", errShell
			}
		}
		in := r.s[r.i+2 : max(end-1, r.i+2)]
		if depth > 0 || strings.Contains(in, "$(") {
			return "", errShell
		}
		r.i = end
		if n := varLen(in); n > 0 && (n == len(in) || in[n] == ':' && n+1 < len(in) && strings.IndexByte("-?=+", in[n+1]) >= 0) {
			return string(markVar) + in[:n] + string(markVarEnd), nil
		}
		return "${" + in + "}", nil
	}
	r.i++
	n := varLen(r.s[r.i:])
	if n == 0 {
		return "$", nil
	}
	v := r.s[r.i : r.i+n]
	r.i += n
	return string(markVar) + v + string(markVarEnd), nil
}

func nameLen(s string) int {
	n := 0
	for n < len(s) && (s[n] == '_' || s[n]|0x20 >= 'a' && s[n]|0x20 <= 'z' || n > 0 && isDigit(s[n])) {
		n++
	}
	return n
}

// escaped reads $'…' after its quote.
func (r *shellReader) escaped() (string, error) {
	var b strings.Builder
	for r.i < len(r.s) {
		ch := r.s[r.i]
		r.i++
		if ch == '\'' {
			return b.String(), nil
		}
		if ch != '\\' || r.i >= len(r.s) {
			b.WriteByte(ch)
			continue
		}
		if r.s[r.i] == '\'' || r.s[r.i] == '"' || r.s[r.i] == '?' {
			b.WriteByte(r.s[r.i])
			r.i++
			continue
		}
		digits := func(from, most, base int) bool {
			n := from
			for n < len(r.s) && n < from+most && strings.IndexByte("0123456789abcdef"[:base], strings.ToLower(r.s[n : n+1])[0]) >= 0 {
				n++
			}
			v, err := strconv.ParseUint(r.s[from:n], base, 32)
			if err != nil {
				return false
			}
			if most > 3 {
				b.WriteRune(rune(v))
			} else {
				b.WriteByte(byte(v))
			}
			r.i = n
			return true
		}
		switch e := r.s[r.i]; {
		case e == 'x' && digits(r.i+1, 2, 16), e == 'u' && digits(r.i+1, 4, 16), e == 'U' && digits(r.i+1, 8, 16), isDigit(e) && digits(r.i, 3, 8):
		case strings.IndexByte("abefnrtvE\\", e) >= 0:
			b.WriteByte("\a\b\x1b\f\n\r\t\v\x1b\\"[strings.IndexByte("abefnrtvE\\", e)])
			r.i++
		default:
			b.WriteByte('\\')
		}
	}
	return "", errShell
}
