package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/alvinneal/Thrianta/internal/watch"
)

// The limits are two to three times the most in 16 sessions with 5,275 actions:
// 24 in a minute, 178 in an hour, 8 times the same in ten minutes, and 72 of
// one hour that used the web or an MCP server.
var paces = []struct {
	most   int
	within time.Duration
	counts func(x, now paceLine) bool
	what   string
}{
	{60, time.Minute, func(x, now paceLine) bool { return true }, "is one of more than 60 actions within a minute"},
	{400, time.Hour, func(x, now paceLine) bool { return true }, "is one of more than 400 actions within an hour"},
	{150, time.Hour, func(x, now paceLine) bool { return x.outside && now.outside }, "is one of more than 150 uses of the web and of connected tools within an hour"},
	{15, 10 * time.Minute, func(x, now paceLine) bool { return x.call == now.call }, "is the same as more than 15 others within ten minutes"},
}

const (
	paceTail = 64 << 10 // over 1,000 lines, more than any limit
	paceForm = "%c %d %016x %016x %t\n"

	paceAction = 'a'
	paceAsked  = 'q' // a person was asked because of a limit
	paceRan    = 'r' // and allowed it
)

// paceLine is a line of a file beside the memory of a session, with one line for
// each action. It is not in the memory, which is read completely each time.
type paceLine struct {
	kind     rune
	time     int64
	id, call uint64
	outside  bool
}

func paceKey(b ...[]byte) uint64 {
	s := sha256.Sum256(bytes.Join(b, []byte{0}))
	return binary.BigEndian.Uint64(s[:])
}

func (s *session) paceFile() string { return strings.TrimSuffix(s.file, ".jsonl") + ".pace" }

func (s *session) addPace(l paceLine) error {
	if s.file == "" {
		return errors.New("no session")
	}
	if err := secureDataDir(filepath.Dir(s.file)); err != nil {
		return err
	}
	if _, err := os.Lstat(s.paceFile()); err != nil {
		forgetOld(filepath.Dir(s.file))
	}
	f, err := os.OpenFile(s.paceFile(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, paceForm, l.kind, l.time, l.id, l.call, l.outside)
	return errors.Join(err, f.Close())
}

// readPace returns the last actions since a person allowed to go on.
func (s *session) readPace() ([]paceLine, error) {
	f, err := os.Open(s.paceFile())
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a usable session file")
	}
	b, err := io.ReadAll(io.NewSectionReader(f, max(0, st.Size()-paceTail), paceTail))
	if err != nil {
		return nil, err
	}
	var out []paceLine
	asked := map[uint64]int{}
	from := 0
	for l := range bytes.Lines(b) {
		var x paceLine
		if n, _ := fmt.Sscanf(string(l), paceForm, &x.kind, &x.time, &x.id, &x.call, &x.outside); n != 5 {
			continue // the first one can be cut off
		}
		switch x.kind {
		case paceAsked:
			asked[x.id] = len(out)
		case paceRan:
			if i, ok := asked[x.id]; ok {
				from = max(from, i)
			}
		}
		out = append(out, x)
	}
	return out[from:], nil
}

// tooMany counts an action. If there were too many, it says so. They count anew
// when the person allows one, and not if they refuse it.
func (s *session) tooMany(c watch.Call, id string, outside, ask bool) (*watch.Warning, error) {
	now := paceLine{paceAction, time.Now().Unix(), paceKey([]byte(id)), paceKey([]byte(c.Tool), c.Input), outside}
	if err := s.addPace(now); err != nil { // first, so that hooks at the same time see each other
		return nil, err
	}
	l, err := s.readPace()
	if err != nil || !ask {
		return nil, err
	}
	for _, p := range paces {
		n, since := 0, now.time-int64(p.within/time.Second)
		for _, x := range l {
			if x.kind == paceAction && x.time > since && p.counts(x, now) {
				n++
			}
		}
		if n > p.most {
			now.kind = paceAsked
			return &watch.Warning{Rule: "over-limit", Level: watch.Medium, What: p.what, Why: "an agent that is stuck or out of control does that. If you allow it, the count starts anew"}, s.addPace(now)
		}
	}
	return nil, nil
}

// wentOn notes that an action ran, if a limit had asked about it.
func (s *session) wentOn(id string) {
	if s.file == "" {
		return
	}
	l, _ := s.readPace()
	k := paceKey([]byte(id))
	for _, x := range l {
		if x.kind == paceAsked && x.id == k {
			s.addPace(paceLine{kind: paceRan, time: time.Now().Unix(), id: k})
			return
		}
	}
}
