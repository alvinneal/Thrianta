package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/alvinneal/Thrianta/internal/watch"
)

// cmdWatch warns about what an agent does in the sandbox. It reads events and
// writes nothing but its warnings.
func (a *App) cmdWatch(args []string) error {
	fs := a.flags("watch")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return usageError{"watch: at most one file"}
	}
	in := io.Reader(os.Stdin)
	if len(pos) == 1 && pos[0] != "-" {
		f, err := os.Open(pos[0])
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	n := 0
	err = watch.Read(in, func(w watch.Warning) {
		n++
		if a.json {
			b, _ := json.Marshal(w)
			fmt.Fprintln(a.Out, string(b))
			return
		}
		fmt.Fprintln(a.Out, w)
	})
	if err == nil && n == 0 && !a.json {
		fmt.Fprintln(a.Out, "No warnings. That is not proof that nothing happened: see docs/WATCH.md.")
	}
	return err
}
