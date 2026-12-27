package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/alvinneal/Thrianta/internal/watch"
)

const (
	maxSession = 8 << 20
	keepFor    = 30 * 24 * time.Hour
)

// session is the memory of one session of Claude Code: a file to which every
// hook adds lines, because several can run at the same time. A line has what an
// action would do. A second line with only its ID says that it ran; there is
// none if the person refused it.
type session struct {
	file   string
	memory watch.Memory
	open   map[string]watch.Memory // not known to have run
}

type sessionLine struct {
	ID   string        `json:"id"`
	Plan *watch.Memory `json:"plan,omitempty"`
}

func (a *App) openSession(id string) (*session, error) {
	s := &session{open: map[string]watch.Memory{}}
	if id == "" {
		return s, errors.New("no session")
	}
	d, err := a.hookDir()
	if err != nil {
		return s, err
	}
	s.file = filepath.Join(d, "sessions", fmt.Sprintf("%x.jsonl", sha256.Sum256([]byte(id))))
	st, err := os.Lstat(s.file)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxSession {
		return s, errors.New("not a usable session file")
	}
	b, err := os.ReadFile(s.file)
	if err != nil {
		return s, err
	}
	for l := range bytes.Lines(b) {
		var x sessionLine
		if json.Unmarshal(l, &x) != nil {
			continue // empty, or cut off when the computer stopped
		}
		if x.Plan != nil {
			s.open[x.ID] = *x.Plan
			s.memory.Add(*x.Plan, false)
		} else if p, ok := s.open[x.ID]; ok {
			s.memory.Add(p, true)
			delete(s.open, x.ID)
		}
	}
	return s, nil
}

// hookDir is the data dir, without the check that it is outside the project: an
// agent can be started in any folder, and the hook has to work there too.
func (a *App) hookDir() (string, error) {
	defer func(old string) { a.Cwd = old }(a.Cwd)
	a.Cwd = ""
	return a.DataDir()
}

func (s *session) add(l sessionLine) error {
	if s.file == "" {
		return errors.New("no session")
	}
	dir := filepath.Dir(s.file)
	if err := secureDataDir(dir); err != nil {
		return err
	}
	if _, err := os.Lstat(s.file); err != nil {
		forgetOld(dir)
	}
	return appendLine(s.file, l)
}

// showsKey reports whether a text has a key in it that was not in this session yet.
func (s *session) showsKey(text string) bool {
	seen := map[string]bool{}
	for _, k := range keysIn(text) {
		if k = fmt.Sprintf("key %x", sha256.Sum256([]byte(k))); !s.memory.Known[k] {
			seen[k] = true
		}
	}
	if len(seen) == 0 {
		return false
	}
	id := fmt.Sprintf("keys %d", time.Now().UnixNano())
	return s.add(sessionLine{id, &watch.Memory{Known: seen}}) == nil && s.add(sessionLine{ID: id}) == nil
}

func appendLine(file string, l any) error {
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	// The line break comes first, in case the last line was cut off.
	_, err = f.Write(append([]byte("\n"), b...))
	return errors.Join(err, f.Close())
}

// forgetOld deletes the memory of sessions that ended long ago.
func forgetOld(dir string) {
	l, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	m, _ := filepath.Glob(filepath.Join(dir, "*.pace"))
	r, _ := filepath.Glob(filepath.Join(dir, "*.root"))
	for _, f := range slices.Concat(l, m, r) {
		if st, err := os.Lstat(f); err == nil && time.Since(st.ModTime()) > keepFor {
			os.Remove(f)
		}
	}
}
