package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/alvinneal/Thrianta/internal/audit"
)

// Whoever runs as the user can write a new log of actions with fingerprints that
// fit. So each fingerprint also goes to the log of the operating system: every
// program can add to that one, and only an administrator can change it. Each
// record has the fingerprint of the one before, so a note about the newest one
// speaks for all of them.
// ponytail: the system keeps its log for some days only. Who can wait that long
// while no agent works, and nobody checks, is not noticed.

const outsideSince = 7 * 24 * time.Hour

// outside is the log of the operating system.
type outside struct {
	note func(line string) error
	read func(prefix string) ([]string, error) // the lines that begin with it
}

// UseSystemLog is for the program, and not for tests.
func (a *App) UseSystemLog() {
	const logger = "/usr/bin/logger"
	run := func(d time.Duration, argv ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), d)
		defer cancel()
		c := exec.CommandContext(ctx, argv[0], argv[1:]...)
		c.Env = []string{}
		return c.Output()
	}
	note := func(line string) error { _, err := run(time.Second, logger, "-t", "thrianta", line); return err }
	since := time.Now().Add(-outsideSince).Format(time.DateTime)
	a.disk = func(dir string) (bool, bool) {
		if a.GOOS == "darwin" {
			b, err := run(5*time.Second, "/usr/bin/fdesetup", "isactive")
			var ended *exec.ExitError
			return strings.TrimSpace(string(b)) == "true", err == nil || errors.As(err, &ended) && strings.TrimSpace(string(b)) == "false"
		}
		return encryptedDisk("/", dir)
	}
	switch a.GOOS {
	case "darwin":
		a.system = &outside{note, func(prefix string) ([]string, error) {
			b, err := run(20*time.Second, "/usr/bin/log", "show", "--start", since, "--style", "ndjson", "--predicate", `process == "logger" AND eventMessage BEGINSWITH "`+prefix+`"`)
			return systemLines(b, prefix), err
		}}
	case "linux":
		if st, err := os.Stat("/run/systemd/journal"); err != nil || !st.IsDir() {
			return // another log, which can be a file of anybody
		}
		a.system = &outside{note, func(prefix string) ([]string, error) {
			b, err := run(20*time.Second, "/usr/bin/journalctl", "-q", "-o", "json", "--since", since, "-t", "thrianta", "_UID="+strconv.Itoa(os.Getuid()))
			return systemLines(b, prefix), err
		}}
	}
}

func systemLines(b []byte, prefix string) (l []string) {
	s := bufio.NewScanner(bytes.NewReader(b))
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		var x struct {
			Mac   string `json:"eventMessage"`
			Linux any    `json:"MESSAGE"` // a list of numbers if it is no plain text
		}
		if json.Unmarshal(s.Bytes(), &x) != nil {
			continue
		}
		line, _ := x.Linux.(string)
		if line += x.Mac; strings.HasPrefix(line, prefix) {
			l = append(l, line)
		}
	}
	return l
}

// outsidePrefix tells the logs of several data folders apart.
func outsidePrefix(dir string) string {
	if d, err := filepath.EvalSymlinks(dir); err == nil {
		dir = d
	}
	return fmt.Sprintf("thrianta %.8x ", sha256.Sum256([]byte(dir)))
}

// noteOutside writes down how the log of actions ends now.
func (a *App) noteOutside(dir string) error {
	if a.system == nil {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(dir, actionsFile+".head"))
	if err != nil {
		return err
	}
	f := strings.Fields(string(b))
	if len(f) != 2 {
		return errors.New("the end of the log is not readable")
	}
	return a.system.note(outsidePrefix(dir) + strings.TrimLeft(f[0], "0") + " " + f[1])
}

// confirmed compares the log with the notes. n is how many there are, and missing
// the newest that speaks of a record that is not there any more.
func (a *App) confirmed(dir string) (n int, missing string, err error) {
	if a.system == nil {
		return 0, "", nil
	}
	notes, err := a.system.read(outsidePrefix(dir)) // first: records are only added
	if err != nil {
		return 0, "", err
	}
	files, _ := filepath.Glob(filepath.Join(dir, "actions-*.jsonl")) // that were full or changed
	have := map[string]bool{}
	for _, f := range append(files, filepath.Join(dir, actionsFile)) {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		good, _, _ := audit.Verify(bytes.NewReader(b))
		for l := range bytes.Lines(b) {
			var r struct {
				Seq  uint64
				Hash string
			}
			if good == 0 || json.Unmarshal(l, &r) != nil {
				break
			}
			good--
			have[fmt.Sprint(r.Seq, " ", r.Hash)] = true
		}
	}
	for _, x := range notes {
		if n++; !have[strings.TrimPrefix(x, outsidePrefix(dir))] {
			missing = x
		}
	}
	return n, missing, nil
}
