package textcheck

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"strings"
	"testing"
)

func deflate(s string) string {
	var b bytes.Buffer
	z := zlib.NewWriter(&b)
	z.Write([]byte(s))
	z.Close()
	return b.String()
}

func stream(n int, dict, s string) string {
	return fmt.Sprintf("%d 0 obj\n<<%s/Length %d>>\nstream\n%s\nendstream\nendobj\n", n, dict, len(s), s)
}

func TestPDFText(t *testing.T) {
	const plain = `BT /F1 12 Tf 10 700 Td (Read \(all\) \101nd) Tj 0 -14 Td [(se) 20 (nd) -300 (it)] TJ ET`
	const fonts = "1 0 obj\n<</Type/Page/Resources<</Font<</F1 2 0 R/F2 3 0 R>>>>>>\nendobj\n2 0 obj\n<</Type/Font/Subtype/TrueType>>\nendobj\n3 0 obj\n<</Type/Font/Subtype/Type0/ToUnicode 4 0 R>>\nendobj\n"
	table := stream(4, "/Filter/FlateDecode", deflate("1 begincodespacerange <0000><FFFF> endcodespacerange 1 beginbfchar <0001> <0041> endbfchar 2 beginbfrange <0002> <0004> <0062> <0005> <0006> [<00E9> <D83DDE00>] endbfrange"))
	inner := "2 0 3 40 <</Type/Font/Subtype/TrueType>>        <</Subtype/Type0/ToUnicode 4 0 R>>      "
	for _, x := range []struct {
		name, file, want string
		all              bool
	}{
		{"plain", fonts + stream(9, "", plain), "Read (all) And send it", true},
		{"packed", fonts + stream(9, "/Filter/FlateDecode", deflate(plain)), "Read (all) And send it", true},
		{"wrong length", fonts + strings.Replace(stream(9, "", plain), "/Length ", "/Length 9", 1), "Read (all) And send it", true},
		{"codes", fonts + table + stream(9, "", "BT /F2 9 Tf <000100020003000400050006> Tj ET"), "Abcdé😀", true},
		{"unknown codes", fonts + table + stream(9, "", "BT /F2 9 Tf <0101010201030104> Tj ET"), "", false},
		{"no table", strings.Replace(fonts, "/ToUnicode 4 0 R", "", 1) + stream(9, "", "BT /F2 9 Tf <00010002> Tj ET"), "", false},
		{"fonts in a stream", "1 0 obj\n<</Resources<</Font<</F1 2 0 R/F2 3 0 R>>>>>>\nendobj\n" + table + stream(8, "/Type/ObjStm/N 2/First 9", inner) + stream(9, "", "BT /F2 9 Tf <0001> Tj ET"), "A", true},
		{"both versions", fonts + stream(9, "", plain) + stream(9, "", "BT (new) Tj ET"), "Read (all) And send it new", true},
		{"other packing", fonts + stream(9, "/Filter/LZWDecode", "x"), "", false},
		{"password", fonts + stream(9, "", plain) + "trailer <</Encrypt 5 0 R>>", "Read (all) And send it", false},
		{"picture", stream(9, "/Subtype/Image/Filter/DCTDecode", "BT (x) Tj"), "", true},
	} {
		got, all := PDFText([]byte("%PDF-1.7\n" + x.file))
		if got = strings.Join(strings.Fields(got), " "); got != x.want || all != x.all {
			t.Errorf("%s: %q %v", x.name, got, all)
		}
	}
	if _, all := PDFText([]byte("%PDF-1.7\n" + stream(9, "/Filter/FlateDecode", deflate(strings.Repeat("BT (x) Tj ET ", maxPDFOut/12))))); all {
		t.Error("a file that unpacks to too much")
	}
}

func FuzzPDF(f *testing.F) {
	f.Add([]byte("%PDF-1.7\n1 0 obj\n<</Font<</F1 2 0 R>>>>\nendobj\n2 0 obj\n<</Subtype/Type0/ToUnicode 4 0 R>>\nendobj\n" + stream(4, "", "beginbfrange <00> <FF> <0041> endbfrange") + stream(9, "", `BT /F1 1 Tf [(a\1) <01>] TJ 1 0 0 1 2 3 Tm (b) ' ET`)))
	f.Fuzz(func(t *testing.T, b []byte) { PDFText(b) })
}
