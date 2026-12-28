package textcheck

import (
	"bytes"
	"compress/zlib"
	"encoding/ascii85"
	"encoding/hex"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Reads the text of a PDF file, as far as that goes without drawing it: enough
// to look for orders to the agent. Pictures, forms and files that need a
// password are not read. Every file can be made by an attacker, so all work is
// under one budget.
// ponytail: text comes in the order of the file, not of the pages, and spaces
// are a guess. Draw the pages if attacks use that.

const (
	// MaxPDF is the largest file that is read.
	MaxPDF    = 32 << 20
	maxPDFOut = 64 << 20 // of all unpacked parts
)

type pdf struct {
	objects map[int]pdfObject
	order   []int
	fonts   map[string][]int // the same name can be another font on another page
	maps    map[int]pdfMap
	left    int
	shown   int
	lost    int // characters without a known meaning
	out     strings.Builder
}

type pdfObject struct{ dict, stream []byte }

// The upper half of the table that Apple used before Unicode.
var macRoman = []rune("ÄÅÇÉÑÖÜáàâäãåçéèêëíìîïñóòôöõúùûü†°¢£§•¶ß®©™´¨≠ÆØ∞±≤≥¥µ∂∑∏π∫ªºΩæø¿¡¬√ƒ≈∆«»… ÀÃÕŒœ–—“”‘’÷◊ÿŸ⁄€‹›ﬁﬂ‡·‚„‰ÂÊÁËÈÍÎÏÌÓÔÒÚÛÙıˆ˜¯˘˙˚¸˝˛ˇ")

// pdfMap says what the codes of a font mean.
type pdfMap struct {
	to   map[string]string
	size int // bytes of a code
	none bool
	mac  bool
}

var (
	pdfObj    = regexp.MustCompile(`(\d{1,9})[\s\x00]+\d{1,5}[\s\x00]+obj\b`)
	pdfRef    = regexp.MustCompile(`/([^\s/<>\[\]()]+)\s+(\d{1,9})\s+\d+\s+R\b`)
	pdfFonts  = regexp.MustCompile(`/Font\s*(?:<<([^>]*)>>|(\d{1,9})\s+\d+\s+R\b)`)
	pdfLength = regexp.MustCompile(`/Length\s+(\d{1,9})\s*(?:/|>>|\r|\n)`)
	pdfFirst  = regexp.MustCompile(`/First\s+(\d{1,9})`)
	pdfUni    = regexp.MustCompile(`/ToUnicode\s+(\d{1,9})\s+\d+\s+R\b`)
	pdfHex    = regexp.MustCompile(`<([0-9A-Fa-f\s]*)>|\[|\]|\b(?:begin|end)bf(?:char|range)\b`)
	pdfOther  = regexp.MustCompile(`/(?:LZWDecode|RunLengthDecode|ASCIIHexDecode|Crypt)\b`)
	pdfImage  = regexp.MustCompile(`/Subtype\s*/Image\b|/(?:DCT|JPX|CCITTFax|JBIG2)Decode\b|/FontFile|/Type\s*/(?:XRef|Metadata)\b|/Length1\b`)
	pdfNeeds  = regexp.MustCompile(`/Encrypt\b`)
)

// IsPDF reports whether this is such a file.
func IsPDF(b []byte) bool { return bytes.Contains(b[:min(len(b), 1024)], []byte("%PDF-")) }

// PDFText returns the text of a file. all is false if a part could not be read;
// pictures do not count.
func PDFText(b []byte) (text string, all bool) {
	p := &pdf{objects: map[int]pdfObject{}, fonts: map[string][]int{}, maps: map[int]pdfMap{}, left: maxPDFOut}
	defer func() {
		if recover() != nil {
			text, all = p.out.String(), false
		}
	}()
	if len(b) > MaxPDF {
		return "", false
	}
	all = p.read(b)
	for _, n := range p.order {
		o := p.objects[n]
		for _, m := range pdfFonts.FindAllSubmatch(o.dict, -1) {
			names := m[1]
			if len(m[2]) > 0 {
				names = p.objects[number(m[2])].dict
			}
			for _, r := range pdfRef.FindAllSubmatch(names, -1) {
				if k, f := string(r[1]), number(r[2]); !slices.Contains(p.fonts[k], f) && len(p.fonts[k]) < 64 {
					p.fonts[k] = append(p.fonts[k], f)
				}
			}
		}
	}
	for _, n := range p.order {
		if s := p.objects[n].stream; bytes.Contains(s, []byte("BT")) && (bytes.Contains(s, []byte("Tj")) || bytes.Contains(s, []byte("TJ")) || bytes.Contains(s, []byte("'"))) {
			p.page(s)
			p.out.WriteString("\n\n")
		}
	}
	return p.out.String(), all && p.left > 0 && p.lost*20 <= p.shown && !pdfNeeds.Match(b)
}

func number(b []byte) int { n, _ := strconv.Atoi(string(b)); return n }

func (p *pdf) read(b []byte) (all bool) {
	all = true
	for at := 0; ; {
		m := pdfObj.FindSubmatchIndex(b[at:])
		if m == nil {
			break
		}
		n, from := number(b[at+m[2]:at+m[3]]), at+m[1]
		end := bytes.Index(b[from:], []byte("endobj"))
		if end < 0 {
			end = len(b) - from
		}
		o := pdfObject{dict: b[from : from+end]}
		at = from + end
		if i := bytes.Index(o.dict, []byte("stream")); i >= 0 && bytes.Contains(o.dict[:i], []byte("<<")) {
			data := from + i + len("stream")
			for data < len(b) && data < from+i+8 && (b[data] == '\r' || b[data] == '\n') {
				data++
			}
			o.dict = o.dict[:i]
			size := -1
			if l := pdfLength.FindSubmatch(o.dict); l != nil && data+number(l[1]) <= len(b) && bytes.HasPrefix(bytes.TrimLeft(b[data+number(l[1]):], "\r\n "), []byte("endstream")) {
				size = number(l[1])
			} else if size = bytes.Index(b[data:], []byte("endstream")); size < 0 {
				size = len(b) - data
			}
			at = data + size
			if !pdfImage.Match(o.dict) {
				var ok bool
				o.stream, ok = p.unpack(o.dict, b[data:data+size])
				all = all && ok
			}
		}
		p.put(n, o)
		if bytes.Contains(o.dict, []byte("/ObjStm")) {
			p.inner(o)
		}
	}
	return all
}

func (p *pdf) put(n int, o pdfObject) {
	if _, ok := p.objects[n]; !ok {
		p.order = append(p.order, n)
	} else if len(p.objects[n].stream) > 0 { // an older version, which a reader does not show: check both
		n = -len(p.order) - 1
		p.order = append(p.order, n)
	}
	p.objects[n] = o
}

// inner takes apart a stream that has other objects in it.
func (p *pdf) inner(o pdfObject) {
	m := pdfFirst.FindSubmatch(o.dict)
	if m == nil || number(m[1]) > len(o.stream) {
		return
	}
	first := number(m[1])
	head := strings.Fields(string(o.stream[:first]))
	for i := 0; i+1 < len(head); i += 2 {
		n, _ := strconv.Atoi(head[i])
		from, _ := strconv.Atoi(head[i+1])
		to := len(o.stream) - first
		if i+3 < len(head) {
			to, _ = strconv.Atoi(head[i+3])
		}
		if from < 0 || to < from || first+to > len(o.stream) {
			return
		}
		p.put(n, pdfObject{dict: o.stream[first+from : first+to]})
	}
}

func (p *pdf) unpack(dict, b []byte) (out []byte, ok bool) {
	if pdfOther.Match(dict) {
		return nil, false
	}
	r := io.Reader(bytes.NewReader(b))
	if bytes.Contains(dict, []byte("/ASCII85Decode")) {
		if i := bytes.Index(b, []byte("~>")); i >= 0 {
			r = bytes.NewReader(b[:i])
		}
		r = ascii85.NewDecoder(r)
	}
	if bytes.Contains(dict, []byte("/FlateDecode")) || regexp.MustCompile(`/Fl\b`).Match(dict) {
		z, err := zlib.NewReader(r)
		if err != nil {
			return nil, false
		}
		r = z
	}
	out, err := io.ReadAll(io.LimitReader(r, int64(max(0, p.left))))
	p.left -= len(out)
	return out, err == nil || len(out) > 0
}

// meaning reads the table of a font.
func (p *pdf) meaning(font int) pdfMap {
	if m, ok := p.maps[font]; ok {
		return m
	}
	o := p.objects[font]
	m := pdfMap{to: map[string]string{}, size: 1, none: true}
	if bytes.Contains(o.dict, []byte("/Type0")) {
		m.size = 2
	}
	m.mac = bytes.Contains(o.dict, []byte("/MacRomanEncoding"))
	if r := pdfUni.FindSubmatch(o.dict); r != nil {
		m.none = false
		var args [][]byte
		mode, list := "", false
		for _, t := range pdfHex.FindAllSubmatch(p.objects[number(r[1])].stream, -1) {
			switch s := string(t[0]); {
			case strings.HasPrefix(s, "begin"):
				mode, args = s, nil
			case strings.HasPrefix(s, "end"):
				mode = ""
			case s == "[":
				list = true
			case s == "]":
				list, args = false, nil
			case mode != "":
				args = append(args, unhex(t[1]))
				a, k := args, len(args)
				switch {
				case mode == "beginbfchar" && k == 2:
					m.set(a[0], 0, a[1], 0)
					args = nil
				case mode == "beginbfrange" && list && k >= 3:
					m.set(a[0], k-3, a[k-1], 0)
					args = append(a[:2:2], make([][]byte, k-2)...) // only their number counts
				case mode == "beginbfrange" && !list && k == 3:
					for i := 0; i <= value(a[1])-value(a[0]) && i < 1<<16 && p.left > 0; i++ {
						m.set(a[0], i, a[2], i)
						p.left -= 8
					}
					args = nil
				}
			}
		}
	}
	p.maps[font] = m
	return m
}

func unhex(b []byte) []byte {
	b = bytes.Join(bytes.Fields(b), nil)
	if len(b)%2 == 1 {
		b = append(b, '0')
	}
	out := make([]byte, len(b)/2)
	n, _ := hex.Decode(out, b)
	return out[:n]
}

func value(b []byte) (n int) {
	for _, c := range b[:min(len(b), 4)] {
		n = n<<8 | int(c)
	}
	return n
}

func (m *pdfMap) set(code []byte, plus int, to []byte, add int) {
	if len(code) == 0 || len(code) > 4 || len(to) < 2 && add == 0 && len(to) == 0 {
		return
	}
	m.size = len(code)
	c, k := value(code)+plus, make([]byte, len(code))
	for i := len(k) - 1; i >= 0; i-- {
		k[i], c = byte(c), c>>8
	}
	if len(to) == 1 {
		to = []byte{0, to[0]}
	}
	var u []uint16
	for i := 0; i+1 < len(to) && i < 32; i += 2 {
		u = append(u, uint16(to[i])<<8|uint16(to[i+1]))
	}
	u[len(u)-1] += uint16(add)
	m.to[string(k)] = string(utf16.Decode(u))
}

// show writes a text of the page. Of several fonts with the name, the one that
// knows most of the codes counts.
func (p *pdf) show(font string, s []byte) {
	best, lost, total := latin(s, false), 0, len(s)
	found := false
	for _, f := range p.fonts[font] {
		m := p.meaning(f)
		if m.none && m.size == 1 {
			if m.mac && !found {
				best = latin(s, true)
			}
			continue
		}
		var b strings.Builder
		n, miss := 0, 0
		for i := 0; i < len(s); i += m.size {
			n++
			if t, ok := m.to[string(s[i:min(i+m.size, len(s))])]; ok {
				b.WriteString(t)
			} else {
				miss++
			}
		}
		p.left -= len(s)
		if !found || miss*max(1, total) < lost*max(1, n) {
			best, lost, total, found = b.String(), miss, n, true
		}
	}
	p.shown += total
	p.lost += lost
	p.out.WriteString(best)
}

func latin(s []byte, mac bool) string {
	r := make([]rune, 0, len(s))
	for _, c := range s {
		if mac && c >= 0x80 {
			r = append(r, macRoman[c-0x80])
		} else if i := bytes.IndexByte([]byte("\x85\x91\x92\x93\x94\x95\x96\x97"), c); i >= 0 {
			r = append(r, []rune("…‘’“”•–—")[i])
		} else if c >= ' ' || c == '\n' || c == '\t' {
			r = append(r, rune(c))
		}
	}
	return string(r)
}

// page follows the commands that write text.
func (p *pdf) page(s []byte) {
	var args []any // float64, string (a name) or []byte (a text)
	font, line := "", 0.0
	gap := func(newLine bool) {
		if newLine {
			p.out.WriteByte('\n')
		} else {
			p.out.WriteByte(' ')
		}
	}
	num := func(i int) float64 {
		if i = len(args) - i; i >= 0 {
			f, _ := args[i].(float64)
			return f
		}
		return 0
	}
	for i := 0; i < len(s) && p.left > 0; {
		switch c := s[i]; {
		case strings.IndexByte(" \t\r\n\f\x00[]{}>)", c) >= 0:
			i++
		case c == '%':
			for i < len(s) && s[i] != '\n' && s[i] != '\r' {
				i++
			}
		case c == '(':
			var t []byte
			t, i = literal(s, i+1)
			args = append(args, t)
		case c == '<':
			if i+1 < len(s) && s[i+1] == '<' {
				i += 2
				continue
			}
			j := bytes.IndexByte(s[i:], '>')
			if j < 0 {
				return
			}
			args = append(args, unhex(s[i+1:i+j]))
			i += j + 1
		default:
			j := i + 1
			for j < len(s) && strings.IndexByte(" \t\r\n\f\x00[]{}<>()/%", s[j]) < 0 {
				j++
			}
			w := string(s[i:j])
			i = j
			if w[0] == '/' {
				args = append(args, w[1:])
				continue
			}
			if f, err := strconv.ParseFloat(w, 64); err == nil && strings.IndexByte("+-.0123456789", w[0]) >= 0 {
				if args = append(args, f); len(args) > 1<<16 {
					args = nil
				}
				continue
			}
			switch w {
			case "Tf":
				if len(args) >= 2 {
					font, _ = args[len(args)-2].(string)
				}
			case "Td", "TD":
				gap(num(1) != 0)
			case "Tm":
				gap(num(1) != line)
				line = num(1)
			case "T*", "BT":
				gap(true)
			case "Tj", "TJ", "'", `"`:
				if w == "'" || w == `"` {
					gap(true)
				}
				for _, a := range args {
					switch a := a.(type) {
					case []byte:
						p.show(font, a)
					case float64:
						if w == "TJ" && a < -180 { // in thousandths of the size: a space
							gap(false)
						}
					}
				}
			case "ID": // a picture between the commands
				if k := bytes.Index(s[i:], []byte("EI")); k >= 0 {
					i += k + 2
				}
			}
			args = args[:0]
		}
	}
}

// literal reads a text in parentheses, and returns where it ends.
func literal(s []byte, i int) (out []byte, end int) {
	for depth := 1; i < len(s); i++ {
		c := s[i]
		switch c {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return out, i + 1
			}
		case '\\':
			if i++; i >= len(s) {
				return out, i
			}
			switch c = s[i]; {
			case c == '\r' || c == '\n':
				if c == '\r' && i+1 < len(s) && s[i+1] == '\n' {
					i++
				}
				continue
			case c >= '0' && c <= '7':
				n := 0
				for k := 0; k < 3 && i < len(s) && s[i] >= '0' && s[i] <= '7'; k++ {
					n = n*8 + int(s[i]-'0')
					i++
				}
				i--
				c = byte(n)
			default:
				if k := strings.IndexByte("nrtbf", c); k >= 0 {
					c = "\n\r\t\b\f"[k]
				}
			}
		}
		out = append(out, c)
	}
	return out, i
}
