//go:build !unix

package main

import (
	"fmt"
	"os"
)

// Nothing could contain a server here, so none is started.
func main() {
	fmt.Fprintln(os.Stderr, "This program works on Linux and macOS only.")
	os.Exit(1)
}
