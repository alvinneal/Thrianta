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
	os.Exit(cli.New(os.Stdout, os.Stderr, env).Run(os.Args[1:]))
}
