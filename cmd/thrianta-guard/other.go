//go:build !unix

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "This program works on Linux and macOS only.")
	os.Exit(1)
}
