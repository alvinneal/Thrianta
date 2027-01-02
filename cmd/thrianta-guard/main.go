//go:build unix

// Command thrianta-guard keeps the list of known malware on this computer. It is
// a program of its own, because thrianta never uses the network.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"
)

const usage = `Usage:
  thrianta-guard update [--all]   get the list of known malware for npm and PyPI
                                  from osv.dev, or what changed; --all: all anew
`

var errUsage = errors.New("usage")

type guard struct {
	state string // folder of the lists
	out   io.Writer
}

func main() {
	g := &guard{out: os.Stdout, state: os.Getenv("XDG_STATE_HOME")}
	if g.state == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			fail(err)
		}
		g.state = filepath.Join(home, ".local", "state")
	}
	g.state = filepath.Join(g.state, "thrianta", "guard")
	if err := g.do(os.Args[1:]); err != nil {
		fail(err)
	}
}

func fail(err error) {
	if errors.Is(err, errUsage) {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	fmt.Fprintln(os.Stderr, "thrianta-guard:", strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) { // the server wrote a part of it
			return '?'
		}
		return r
	}, err.Error()))
	os.Exit(1)
}

func (g *guard) do(args []string) error {
	all := len(args) == 2 && args[1] == "--all"
	if len(args) == 0 || args[0] != "update" || len(args) > 1 && !all {
		return errUsage
	}
	return g.updateMalware(all)
}

// lock is released when the file is closed or this program ends.
func (g *guard) lock(name string, how int) (*os.File, error) {
	file := filepath.Join(g.state, "locks", name)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	for err = syscall.EINTR; err == syscall.EINTR; {
		err = syscall.Flock(int(f.Fd()), how)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// lockAlone waits until nobody else holds the lock, but not for ever.
func (g *guard) lockAlone(name string) (*os.File, error) {
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		f, err := g.lock(name, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil || err != syscall.EWOULDBLOCK || time.Now().After(end) {
			return f, err
		}
	}
}
