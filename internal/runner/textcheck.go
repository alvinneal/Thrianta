package runner

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// TextCheck gives a text to thrianta-textcheck and returns its findings, one
// JSON object per line. With an error, the findings are what was found until
// then.
func TextCheck(ctx context.Context, path string, env []string, text string) ([]byte, error) {
	if !filepath.IsAbs(path) || baseName(path) != "thrianta-textcheck" {
		return nil, fmt.Errorf("%w: not the text check", ErrDenied)
	}
	if err := checkTrusted(path); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, path, "--json")
	isolate(cmd)
	cmd.Env, cmd.Dir, cmd.Stdin = env, filepath.Dir(path), strings.NewReader(text)
	out, errs := &limitedBuffer{max: 1 << 20}, &limitedBuffer{max: 500}
	cmd.Stdout, cmd.Stderr = out, errs
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if ctx.Err() != nil {
		err = errors.New("it took too long")
	} else if s := strings.TrimSpace(errs.buf.String()); err != nil && s != "" {
		err = errors.New(strings.TrimPrefix(s, "error: "))
	}
	return out.buf.Bytes(), err
}
