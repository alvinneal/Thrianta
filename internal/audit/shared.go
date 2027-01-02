package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"
)

// A shared log is written by many short programs, such as the hook that runs
// before and after each action of an agent. They cannot read all of it each
// time as Open does, so a second file has its length and last hash. If the end
// of the log does not fit to that, somebody changed it: the log is set aside and
// a new one begins, whose first record says so.

const (
	TypeAction    = "hook.action"
	TypeRestarted = "log.restarted" // the log before this one was changed
	TypeContinued = "log.continued" // the log before this one was full

	maxLine  = 64 << 10
	lockTime = 2 * time.Second
	headForm = "%020d %s\n"
)

var maxShared int64 = 32 << 20 // changed by a test

type sharedStart struct {
	Reason string `json:"reason"`
	File   string `json:"file,omitempty"` // where the log before this one is
	Count  uint64 `json:"count"`          // what that one should have
	Hash   string `json:"hash"`
}

// AppendShared adds a record. changed says why the log was not as it was left;
// the record is written nevertheless.
func AppendShared(path, actor, typ string, payload any) (changed string, err error) {
	hf, err := os.OpenFile(path+".head", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return "", err
	}
	defer hf.Close() // also unlocks it
	for end := time.Now().Add(lockTime); ; time.Sleep(2 * time.Millisecond) {
		if err = tryLock(hf); err == nil {
			break
		}
		if time.Now().After(end) {
			return "", fmt.Errorf("the log is in use: %w", err)
		}
	}
	count, hash, err := readHead(hf)
	if err != nil {
		changed = err.Error()
	}
	size, last, err := lastRecord(path)
	switch {
	case changed != "":
	case err != nil:
		changed = err.Error()
	case last.Seq == count && last.Hash == hash:
	case last.Seq == count+1 && last.PrevHash == hash: // stopped before the head was written
		count, hash = last.Seq, last.Hash
	default:
		changed = fmt.Sprintf("the log ends with record %d, and it should be %d", last.Seq, count)
		if last.Seq == count {
			changed = fmt.Sprintf("record %d is not the one that was written", count)
		}
	}
	write := func(typ string, payload any) error {
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		r := Record{V: RecordVersion, Seq: count + 1, Time: time.Now().UTC(), Actor: actor, Type: typ, Payload: raw, PrevHash: hash}
		if r.Hash, err = computeHash(r); err != nil {
			return err
		}
		line, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if len(line) >= maxLine {
			return errors.New("the record is too long")
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, err = f.Write(append(line, '\n'))
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
		count, hash = r.Seq, r.Hash
		_, err = hf.WriteAt(fmt.Appendf(nil, headForm, count, hash), 0)
		return err
	}
	if changed != "" || size > maxShared {
		s, t := sharedStart{Reason: changed, Count: count, Hash: hash}, TypeRestarted
		if changed == "" {
			s.Reason, t = "the log was full", TypeContinued
		}
		aside := fmt.Sprintf("%s-%d.jsonl", strings.TrimSuffix(path, ".jsonl"), time.Now().UnixNano())
		if err := os.Rename(path, aside); err == nil {
			s.File = aside
		} else if !errors.Is(err, fs.ErrNotExist) {
			return changed, err
		}
		if err := hf.Truncate(0); err != nil {
			return changed, err
		}
		count, hash = 0, Genesis
		if err := write(t, s); err != nil {
			return changed, err
		}
	}
	return changed, write(typ, payload)
}

// ReadShared returns the records of a shared log. An error says that they are
// not as they were written, or cannot be read; the records are those before it.
func ReadShared(path string) ([]Record, error) {
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	n, hash, broken := Verify(bytes.NewReader(b))
	var out []Record
	for l := range bytes.Lines(b) {
		var r Record
		if uint64(len(out)) == n || json.Unmarshal(l, &r) != nil {
			break
		}
		out = append(out, r)
	}
	if broken != nil {
		return out, broken
	}
	f, err := os.Open(path + ".head")
	if errors.Is(err, fs.ErrNotExist) && n == 0 {
		return nil, nil // nothing was written yet
	}
	if err != nil {
		return out, err
	}
	defer f.Close()
	count, want, err := readHead(f)
	if err != nil {
		return out, err
	}
	// One more is there if a program was stopped, or writes just now.
	if n == count && hash == want || n == count+1 && out[n-1].PrevHash == want {
		return out, nil
	}
	return out, fmt.Errorf("the log has %d records and should have %d, or its end was changed", n, count)
}

func readHead(f *os.File) (count uint64, hash string, err error) {
	b, err := io.ReadAll(io.NewSectionReader(f, 0, 200))
	if err != nil {
		return 0, "", err
	}
	if len(b) == 0 {
		return 0, Genesis, nil
	}
	if _, err := fmt.Sscanf(string(b), headForm, &count, &hash); err != nil || len(hash) != len(Genesis) || string(b) != fmt.Sprintf(headForm, count, hash) {
		return 0, Genesis, errors.New("the file with the end of the log was changed")
	}
	return count, hash, nil
}

// lastRecord returns the last record, or an empty one with the first hash.
func lastRecord(path string) (size int64, r Record, err error) {
	none := Record{Hash: Genesis}
	st, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, none, nil
	}
	if err != nil {
		return 0, none, err
	}
	if !st.Mode().IsRegular() {
		return 0, none, errors.New("the log is not a file")
	}
	if st.Size() == 0 {
		return 0, none, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, none, err
	}
	defer f.Close()
	from := max(0, st.Size()-maxLine)
	b, err := io.ReadAll(io.NewSectionReader(f, from, maxLine))
	if err != nil {
		return 0, none, err
	}
	cut := errors.New("the last record of the log is damaged")
	if b[len(b)-1] != '\n' {
		return st.Size(), none, cut
	}
	b = b[bytes.LastIndexByte(b[:len(b)-1], '\n')+1:]
	if json.Unmarshal(b, &r) != nil {
		return st.Size(), none, cut
	}
	if h, err := computeHash(r); err != nil || h != r.Hash {
		return st.Size(), none, cut
	}
	return st.Size(), r, nil
}
