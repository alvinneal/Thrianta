// Command thrianta-textcheck warns about text that gives orders to an agent.
//
// It is a program of its own because it loads a library that is not written in
// Go: a mistake there cannot touch the inventory or the audit log, and the
// thrianta command stays a single static file.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/alvinneal/Thrianta/internal/platform"
	"github.com/alvinneal/Thrianta/internal/textcheck"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %q\n", err.Error())
		os.Exit(1)
	}
}

func run() error {
	env := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	dir := flag.String("model", filepath.Join(platform.NewResolver(runtime.GOOS, env).ThriantaDataDir(), "textcheck"), "folder with the model")
	asJSON := flag.Bool("json", false, "one finding per line as JSON")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: thrianta-textcheck [--json] [--model DIR] [FILE]\n\nWarns if a text (default: standard input) gives orders to an agent. See docs/TEXTCHECK.md.")
	}
	flag.Parse()
	in := io.Reader(os.Stdin)
	if flag.NArg() > 1 {
		return errors.New("at most one file")
	}
	if flag.NArg() == 1 && flag.Arg(0) != "-" {
		f, err := os.Open(flag.Arg(0))
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	text, err := io.ReadAll(io.LimitReader(in, textcheck.MaxPDF+1))
	if err != nil {
		return err
	}
	var partly error
	if textcheck.IsPDF(text) {
		s, all := textcheck.PDFText(text)
		if text = []byte(s); !all {
			partly = errors.New("not all of the PDF file could be read")
		}
	}
	c, err := textcheck.Load(*dir)
	if err != nil {
		return err
	}
	found, err := c.Check(string(text))
	for _, f := range found {
		if *asJSON {
			b, _ := json.Marshal(f)
			fmt.Println(string(b))
		} else {
			fmt.Println(f)
		}
	}
	err = errors.Join(err, partly)
	if err == nil && len(found) == 0 && !*asJSON {
		fmt.Println("No warnings. That is not proof that the text is harmless: see docs/TEXTCHECK.md.")
	}
	return err
}
