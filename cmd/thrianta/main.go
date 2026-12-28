// Command thrianta is the Thrianta CLI.
package main

import (
	"os"
	"strings"

	"github.com/alvinneal/Thrianta/internal/cli"
)

func main() {
	env := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			env[k] = v
		}
	}
	app := cli.New(os.Stdout, os.Stderr, env)
	app.UseSystemLog()
	os.Exit(app.Run(os.Args[1:]))
}
