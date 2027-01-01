package watch

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

var previewTime = time.Second // changed by a test

// lost is what a deletion would remove.
type lost struct {
	files  int
	bytes  int64
	newest string
	when   time.Time
	some   bool // something is there
	part   bool // there is more
}

// deleted counts what rm would delete. It follows no links, as rm does not. The
// system can hold a program that opens a folder of another app until the person
// answers, so this does not wait for the end.
func (w *planned) deleted() (lost, bool) {
	var gone []string
	for _, f := range w.gone {
		if strings.HasPrefix(w.home+"/", strings.TrimRight(f, "/.*")+"/") {
			return lost{}, false // the whole home folder or more: a number says less than that
		}
		gone = append(gone, f)
	}
	var (
		mu   sync.Mutex
		l    lost
		stop bool
		done = make(chan struct{})
	)
	count := func(f string, d fs.DirEntry, err error) error {
		var st fs.FileInfo
		if err == nil && !d.IsDir() {
			st, err = d.Info()
		}
		mu.Lock()
		defer mu.Unlock()
		if stop {
			return filepath.SkipAll
		}
		if err != nil {
			l.part = true
			return nil
		}
		l.some = true
		if st == nil {
			return nil
		}
		l.files++
		l.bytes += st.Size()
		if st.ModTime().After(l.when) {
			l.newest, l.when = f, st.ModTime()
		}
		return nil
	}
	go func() {
		defer close(done)
		var all []string
		for _, f := range gone {
			if _, err := os.Lstat(f); err == nil {
				all = append(all, f)
			} else if m, err := filepath.Glob(f); err == nil {
				all = append(all, m...)
				if len(m) == 0 { // or it is a variable whose value is not known
					mu.Lock()
					l.part = true
					mu.Unlock()
				}
			}
		}
		slices.Sort(all)
		for i, f := range all {
			if !slices.ContainsFunc(all[:i], func(up string) bool { return f == up || strings.HasPrefix(f, up+"/") }) {
				filepath.WalkDir(f, count)
			}
		}
	}()
	end := time.NewTimer(previewTime)
	defer end.Stop()
	var late bool
	select {
	case <-done:
	case <-end.C:
		late = true
	}
	mu.Lock()
	defer mu.Unlock()
	stop = true
	l.part = l.part || late || w.more
	return l, l.some
}

func (l lost) String() string {
	s := number(l.files) + " files, " + size(l.bytes)
	if l.files == 1 {
		s = "1 file, " + size(l.bytes)
	}
	if l.part {
		s = "at least " + s
	}
	return s
}

func number(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func size(n int64) string {
	f, unit := float64(n), "B"
	for _, u := range []string{"KB", "MB", "GB", "TB"} {
		if f < 1000 {
			break
		}
		f, unit = f/1000, u
	}
	if unit == "B" || f >= 10 {
		return fmt.Sprintf("%.0f %s", f, unit)
	}
	return fmt.Sprintf("%.1f %s", f, unit)
}

// preview says what an action would do that already gives a question. short has
// no names of files, for the log.
func (w *planned) preview(l []Warning) (text, short string) {
	has := func(rule string) bool { return slices.ContainsFunc(l, func(x Warning) bool { return x.Rule == rule }) }
	if has("destroys") && len(w.gone) > 0 {
		if x, ok := w.deleted(); ok {
			short = "would delete " + x.String()
			text = "It " + short + "."
			if x.newest != "" {
				text += " The newest is " + quote(filepath.Base(x.newest)) + ", changed " + x.when.Format("2006-01-02 15:04") + "."
			}
		}
	}
	if has("publishes") && w.pkg != "" {
		var p struct{ Name, Version string }
		if st, err := os.Stat(w.pkg); err == nil && st.Mode().IsRegular() && st.Size() < 1<<20 {
			if b, err := os.ReadFile(w.pkg); err == nil && json.Unmarshal(b, &p) == nil && p.Name != "" {
				text = strings.TrimSpace(text + " The package is " + quote(p.Name) + ", version " + quote(p.Version) + ".")
			}
		}
	}
	return text, short
}
