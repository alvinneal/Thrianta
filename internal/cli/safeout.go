package cli

import (
	"fmt"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

// safeWriter neutralizes terminal control characters in everything the CLI
// prints. Names, paths and arguments come from config files and process
// command lines that other software (or an attacker) controls; raw escape
// sequences in them could rewrite the terminal, hide lines or spoof output,
// and bidi overrides could make text read differently than it is.
//
// Each such character is written as the six-character text \uXXXX. Inside a
// JSON string that is the standard escape for the same character, so JSON
// output keeps its exact meaning; in text output the character becomes
// visible instead of acting on the terminal.
type safeWriter struct {
	w       io.Writer
	pending []byte
}

var lineBreaks = strings.NewReplacer("\n", `\n`, "\t", `\t`, "\r", `\r`)

// singleLines makes line breaks and tabs visible in every string v points to.
// Text output is made of lines and columns, and safeWriter cannot tell the
// CLI's own from those in a server or file name, which could forge entries.
func singleLines(v any) { singleLinesValue(reflect.ValueOf(v).Elem()) }

func singleLinesValue(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		if v.CanSet() {
			v.SetString(lineBreaks.Replace(v.String()))
		}
	case reflect.Pointer:
		if !v.IsNil() {
			singleLinesValue(v.Elem())
		}
	case reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			singleLinesValue(v.Index(i))
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			singleLinesValue(v.Field(i))
		}
	}
}

func newSafeWriter(w io.Writer) io.Writer {
	if _, ok := w.(*safeWriter); ok || w == nil {
		return w
	}
	return &safeWriter{w: w}
}

func unsafeRune(r rune) bool {
	switch {
	case r == '\n' || r == '\t':
		return false
	case r < 0x20 || r == 0x7f: // C0 controls (ESC, CR, BEL, backspace...), DEL
		return true
	case r >= 0x80 && r <= 0x9f: // C1 controls (CSI, OSC...)
		return true
	case r == 0x061c || r == 0x200e || r == 0x200f, // bidi marks
		r >= 0x202a && r <= 0x202e, // bidi embeddings and overrides
		r >= 0x2066 && r <= 0x2069, // bidi isolates
		r == 0x2028 || r == 0x2029, // line and paragraph separators
		r == 0xfeff:                // zero-width no-break space
		return true
	}
	return false
}

func (s *safeWriter) Write(p []byte) (int, error) {
	n := len(p)
	buf := append(s.pending, p...)
	s.pending = nil
	out := make([]byte, 0, len(buf))
	for i := 0; i < len(buf); {
		if !utf8.FullRune(buf[i:]) {
			s.pending = append([]byte(nil), buf[i:]...) // rune split across writes
			break
		}
		r, size := utf8.DecodeRune(buf[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			out = append(out, "\uFFFD"...)
		case unsafeRune(r):
			out = append(out, fmt.Sprintf(`\u%04x`, r)...)
		default:
			out = append(out, buf[i:i+size]...)
		}
		i += size
	}
	if _, err := s.w.Write(out); err != nil {
		return 0, err
	}
	return n, nil
}
