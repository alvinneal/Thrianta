// Package runner is the only path through which Thrianta executes anything.
// The default runner denies every execution. Version probes use Probe, which
// runs an allowlisted binary with exactly "--version": no shell, an empty
// environment, a timeout and bounded output.
package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/alvinneal/Thrianta/internal/redact"
)

// ErrDenied is returned for any execution the runner does not permit.
var ErrDenied = errors.New("execution denied")

type Cmd struct {
	Path string   // absolute path; never resolved through a shell or PATH
	Args []string // arguments after argv[0]
}

type Result struct {
	Output   string // first line of combined output, redacted and bounded
	ExitCode int
}

type Runner interface {
	Run(ctx context.Context, c Cmd) (Result, error)
}

// Deny rejects everything and counts attempts.
type Deny struct{ attempts atomic.Int64 }

func (d *Deny) Run(context.Context, Cmd) (Result, error) {
	d.attempts.Add(1)
	return Result{}, ErrDenied
}

// Attempts returns how many executions were requested (and refused).
func (d *Deny) Attempts() int64 { return d.attempts.Load() }

// Probe allows "<allowlisted binary> --version" only.
type Probe struct {
	Allow     map[string]bool // lower-case basenames without extension
	Timeout   time.Duration
	MaxOutput int
	mu        sync.Mutex
	runs      int
}

func NewProbe(allow []string) *Probe {
	m := map[string]bool{}
	for _, a := range allow {
		m[strings.ToLower(a)] = true
	}
	return &Probe{Allow: m, Timeout: 3 * time.Second, MaxOutput: 4096}
}

func baseName(p string) string {
	b := strings.ToLower(filepath.Base(filepath.FromSlash(p)))
	for _, ext := range []string{".exe", ".cmd", ".bat", ".com"} {
		b = strings.TrimSuffix(b, ext)
	}
	return b
}

// Check validates a command without running it.
func (p *Probe) Check(c Cmd) error {
	if !filepath.IsAbs(filepath.FromSlash(c.Path)) {
		return fmt.Errorf("%w: path must be absolute", ErrDenied)
	}
	if len(c.Args) != 1 || c.Args[0] != "--version" {
		return fmt.Errorf("%w: only --version is allowed", ErrDenied)
	}
	if !p.Allow[baseName(c.Path)] {
		return fmt.Errorf("%w: %s is not allowlisted", ErrDenied, baseName(c.Path))
	}
	ext := strings.ToLower(filepath.Ext(c.Path))
	if ext == ".cmd" || ext == ".bat" {
		return fmt.Errorf("%w: batch files run through cmd.exe", ErrDenied)
	}
	return nil
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(b []byte) (int, error) {
	if room := l.max - l.buf.Len(); room > 0 {
		if len(b) > room {
			l.buf.Write(b[:room])
		} else {
			l.buf.Write(b)
		}
	}
	return len(b), nil
}

func (p *Probe) Run(ctx context.Context, c Cmd) (Result, error) {
	if err := p.Check(c); err != nil {
		return Result{}, err
	}
	if err := checkTrusted(filepath.FromSlash(c.Path)); err != nil {
		return Result{}, err
	}
	work, err := os.MkdirTemp("", "thrianta-probe-")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(work)
	p.mu.Lock()
	p.runs++
	p.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.FromSlash(c.Path), c.Args...)
	isolate(cmd)
	cmd.Env = []string{} // empty, not inherited
	cmd.Dir = work       // private, empty, removed afterwards
	cmd.Stdin = nil
	out := &limitedBuffer{max: p.MaxOutput}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.WaitDelay = time.Second
	err = cmd.Run()
	res := Result{ExitCode: -1}
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	line := strings.TrimSpace(out.buf.String())
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	if len(line) > 200 {
		line = line[:200]
	}
	fields, _ := redact.Args(strings.Fields(line))
	res.Output = strings.Join(fields, " ")
	if ctx.Err() != nil {
		return res, fmt.Errorf("probe %s: timeout", baseName(c.Path))
	}
	return res, err
}

func (p *Probe) Runs() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.runs
}

// CheckTrusted reports an error if someone other than root or the current
// user could have changed a file that is about to run.
func CheckTrusted(path string) error { return checkTrusted(path) }
