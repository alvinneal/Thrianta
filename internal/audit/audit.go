// Package audit implements the append-only, SHA-256 hash-chained audit log.
//
// The log is a JSONL file in the Thrianta data dir (never inside a project or
// workspace), opened O_APPEND with mode 0600 and fsynced after every record.
// Each line is one Record carrying prev_hash and hash. The chain head (hash
// and record count) is mirrored into SQLite through HeadStore so that
// truncation of the file tail is detectable.
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// RecordVersion versions the audit record format.
const RecordVersion = 1

// Genesis is the prev_hash of the first record.
var Genesis = strings.Repeat("0", 64)

// Record types written by discovery.
const (
	TypeScanStarted  = "scan.started"
	TypeScanFinished = "scan.finished"
	TypeChange       = "inventory.change"
	TypeManualAdd    = "manual.add"
	TypeManualEdit   = "manual.edit"
	TypeManualRemove = "manual.remove"
	TypeAnnotate     = "inventory.annotate"
	TypeScanFailed   = "scan.failed"
)

type Record struct {
	V        int             `json:"v" doc:"Record format version."`
	Seq      uint64          `json:"seq" doc:"Sequence number, starting at 1, with no gaps."`
	Time     time.Time       `json:"time" doc:"Time the record was written (UTC)."`
	Actor    string          `json:"actor" doc:"Who caused the record: user@host, or a component."`
	Type     string          `json:"type" doc:"Record type: scan.started, scan.finished, scan.failed, inventory.change, inventory.annotate, manual.add, manual.edit, manual.remove; in actions.jsonl hook.action (the payload is an event), log.restarted, log.continued."`
	Payload  json.RawMessage `json:"payload" doc:"Type-specific details. Never contains secret values."`
	PrevHash string          `json:"prev_hash" doc:"hash of the previous record (64 zeros for the first record)."`
	Hash     string          `json:"hash" doc:"sha256 (hex) of the canonical JSON of this record with hash set to \"\"."`
}

// computeHash hashes the canonical encoding of the record with Hash empty.
func computeHash(r Record) (string, error) {
	r.Hash = ""
	var buf bytes.Buffer
	if err := json.Compact(&buf, r.Payload); err != nil {
		return "", err
	}
	r.Payload = buf.Bytes()
	b, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}

// HeadStore persists the chain head outside the log file.
type HeadStore interface {
	AuditHead() (count uint64, hash string, err error)
	SetAuditHead(count uint64, hash string) error
}

type Log struct {
	mu    sync.Mutex
	path  string
	f     *os.File
	seq   uint64
	head  string
	heads HeadStore
	now   func() time.Time
}

// Open opens (creating if needed) the log at path. It reads the existing
// tail to continue the chain. It refuses to append to a log whose existing
// content does not verify, so a tampered log cannot be silently extended.
func Open(path string, heads HeadStore) (*Log, error) {
	count, head, err := VerifyFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open %s: %w", path, err)
	}
	if err := ensureMode(path); err != nil {
		f.Close()
		return nil, err
	}
	if count == 0 {
		head = Genesis
	}
	l := &Log{path: path, f: f, seq: count, head: head, heads: heads, now: func() time.Time { return time.Now().UTC() }}
	if heads != nil {
		hc, hh, err := heads.AuditHead()
		if err != nil {
			f.Close()
			return nil, err
		}
		if hc > count {
			f.Close()
			return nil, &ChainError{Line: int(count), Msg: fmt.Sprintf("log has %d records but database head records %d: log truncated", count, hc)}
		}
		if hc == count && hc > 0 && hh != head {
			f.Close()
			return nil, &ChainError{Line: int(count), Msg: "log head does not match database head"}
		}
		if hc < count {
			// A crash between fsync and head update; the file is authoritative
			// because it verified. Catch the database up.
			if err := heads.SetAuditHead(count, head); err != nil {
				f.Close()
				return nil, err
			}
		}
	}
	return l, nil
}

// Append writes one record and fsyncs it before returning.
func (l *Log) Append(actor, typ string, payload any) (Record, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	raw, err := json.Marshal(payload)
	if err != nil {
		return Record{}, err
	}
	r := Record{V: RecordVersion, Seq: l.seq + 1, Time: l.now(), Actor: actor, Type: typ, Payload: raw, PrevHash: l.head}
	if r.Hash, err = computeHash(r); err != nil {
		return Record{}, err
	}
	line, err := json.Marshal(r)
	if err != nil {
		return Record{}, err
	}
	line = append(line, '\n')
	if _, err := l.f.Write(line); err != nil {
		return Record{}, fmt.Errorf("audit: write: %w", err)
	}
	if err := l.f.Sync(); err != nil {
		return Record{}, fmt.Errorf("audit: fsync: %w", err)
	}
	l.seq, l.head = r.Seq, r.Hash
	if l.heads != nil {
		if err := l.heads.SetAuditHead(l.seq, l.head); err != nil {
			return r, fmt.Errorf("audit: record head: %w", err)
		}
	}
	return r, nil
}

func (l *Log) Head() (uint64, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq, l.head
}

func (l *Log) Path() string { return l.path }

func (l *Log) Close() error { return l.f.Close() }

// ChainError describes where and why verification failed.
type ChainError struct {
	Line int
	Msg  string
}

func (e *ChainError) Error() string {
	return fmt.Sprintf("audit chain broken at record %d: %s", e.Line, e.Msg)
}

// VerifyFile checks every record's hash and linkage. It returns the record
// count and head hash.
func VerifyFile(path string) (uint64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	return Verify(f)
}

func Verify(r io.Reader) (uint64, string, error) {
	br := bufio.NewReaderSize(r, 1<<16)
	prev := Genesis
	var n uint64
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			if line[len(line)-1] != '\n' {
				return n, prev, &ChainError{int(n + 1), "truncated record (no trailing newline)"}
			}
			var rec Record
			dec := json.NewDecoder(bytes.NewReader(line))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&rec); err != nil {
				return n, prev, &ChainError{int(n + 1), "malformed record: " + err.Error()}
			}
			if rec.Seq != n+1 {
				return n, prev, &ChainError{int(n + 1), fmt.Sprintf("sequence %d, want %d", rec.Seq, n+1)}
			}
			if rec.PrevHash != prev {
				return n, prev, &ChainError{int(n + 1), "prev_hash does not match previous record"}
			}
			h, err := computeHash(rec)
			if err != nil {
				return n, prev, &ChainError{int(n + 1), err.Error()}
			}
			if h != rec.Hash {
				return n, prev, &ChainError{int(n + 1), "hash mismatch (record modified)"}
			}
			prev = rec.Hash
			n++
		}
		if err == io.EOF {
			return n, prev, nil
		}
		if err != nil {
			return n, prev, err
		}
	}
}

// VerifyResult is the outcome of a full verification against the head store.
type VerifyResult struct {
	Path      string `json:"path"`
	Records   uint64 `json:"records"`
	Head      string `json:"head"`
	DBRecords uint64 `json:"db_records"`
	DBHead    string `json:"db_head"`
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
}

// VerifyWithHead verifies the file chain and that it matches the head store.
func VerifyWithHead(path string, heads HeadStore) VerifyResult {
	res := VerifyResult{Path: path}
	n, h, err := VerifyFile(path)
	if errors.Is(err, os.ErrNotExist) {
		err, n, h = nil, 0, Genesis
	}
	res.Records, res.Head = n, h
	dc, dh, herr := heads.AuditHead()
	res.DBRecords, res.DBHead = dc, dh
	switch {
	case err != nil:
		res.Error = err.Error()
	case herr != nil:
		res.Error = "reading database head: " + herr.Error()
	case dc != n:
		res.Error = fmt.Sprintf("record count mismatch: log has %d, database head says %d", n, dc)
	case n > 0 && dh != h:
		res.Error = "head hash mismatch between log and database"
	default:
		res.OK = true
	}
	return res
}
