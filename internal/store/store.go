// Package store persists scans, inventory, changes and manual entries in
// SQLite (pure-Go driver, WAL mode) with forward-only migrations.
package store

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/alvinneal/Thrianta/internal/contracts"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// ErrNotFound is returned when a requested row does not exist.
var ErrNotFound = errors.New("not found")

type Store struct {
	db   *sql.DB
	path string
}

// Open opens or creates the database and applies pending migrations.
func Open(path string) (*Store, error) {
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600); err == nil {
		f.Close()
	} else {
		return nil, fmt.Errorf("store: create %s: %w", path, err)
	}
	dsn := path + "?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // serialize writers; SQLite has one writer anyway
	s := &Store{db: db, path: path}
	if err := s.migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }
func (s *Store) Path() string { return s.path }

// SchemaVersion returns the highest applied migration.
func (s *Store) SchemaVersion() (int, error) {
	var v int
	err := s.db.QueryRow(`SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&v)
	return v, err
}

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)`); err != nil {
		return err
	}
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	cur, err := s.SchemaVersion()
	if err != nil {
		return err
	}
	for _, e := range entries {
		num, _, ok := strings.Cut(e.Name(), "_")
		v, err := strconv.Atoi(num)
		if !ok || err != nil {
			return fmt.Errorf("store: bad migration name %q", e.Name())
		}
		if v <= cur {
			continue
		}
		body, err := migrationFS.ReadFile("migrations/" + e.Name())
		if err != nil {
			return err
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, string(body)); err != nil {
			tx.Rollback()
			return fmt.Errorf("store: migration %s: %w", e.Name(), err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version,name,applied_at) VALUES(?,?,?)`, v, e.Name(), now()); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func now() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func ts(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTS(s sql.NullString) time.Time {
	if !s.Valid || s.String == "" {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339Nano, s.String)
	return t
}

// ---- audit head (implements audit.HeadStore) ----

func (s *Store) AuditHead() (uint64, string, error) {
	var c, h sql.NullString
	s.db.QueryRow(`SELECT value FROM meta WHERE key='audit_count'`).Scan(&c)
	s.db.QueryRow(`SELECT value FROM meta WHERE key='audit_head'`).Scan(&h)
	n, _ := strconv.ParseUint(c.String, 10, 64)
	return n, h.String, nil
}

func (s *Store) SetAuditHead(count uint64, hash string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for k, v := range map[string]string{"audit_count": strconv.FormatUint(count, 10), "audit_head": hash} {
		if _, err := tx.Exec(`INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, k, v); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---- scans ----

// BeginScan records a running scan and returns it with an assigned ID.
func (s *Store) BeginScan(sc contracts.Scan) (contracts.Scan, error) {
	var seq int
	if err := s.db.QueryRow(`SELECT COALESCE(MAX(seq),0)+1 FROM scans`).Scan(&seq); err != nil {
		return sc, err
	}
	sc.ID = fmt.Sprintf("scan-%06d", seq)
	sc.SchemaVersion = contracts.SchemaVersion
	_, err := s.db.Exec(`INSERT INTO scans(id,seq,schema_version,started_at,os,actor,probe_versions,status) VALUES(?,?,?,?,?,?,?,'running')`,
		sc.ID, seq, sc.SchemaVersion, ts(sc.Started), sc.OS, sc.Actor, sc.ProbeVersions)
	return sc, err
}

// FinishScan stores the results of a scan atomically: coverage, the
// detected-only inventory, the final snapshot, the changes and the new
// materialized current inventory.
func (s *Store) FinishScan(sc contracts.Scan, detected contracts.Inventory, final contracts.Inventory, changes []contracts.ChangeEvent) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	det, err := json.Marshal(detected)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE scans SET finished_at=?, status='complete', detected_json=? WHERE id=?`, ts(sc.Finished), string(det), sc.ID); err != nil {
		return err
	}
	for _, c := range final.Coverage {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO coverage(scan_id,scanner,scope,status,reason) VALUES(?,?,?,?,?)`, sc.ID, c.Scanner, c.Scope, c.Status, c.Reason); err != nil {
			return err
		}
	}
	for _, e := range final.Entities {
		b, _ := json.Marshal(e)
		if _, err := tx.Exec(`INSERT INTO scan_entities(scan_id,entity_id,data) VALUES(?,?,?)`, sc.ID, e.ID, string(b)); err != nil {
			return err
		}
	}
	for _, e := range final.Edges {
		b, _ := json.Marshal(e)
		if _, err := tx.Exec(`INSERT INTO scan_edges(scan_id,edge_id,data) VALUES(?,?,?)`, sc.ID, e.ID, string(b)); err != nil {
			return err
		}
	}
	for _, c := range changes {
		b, _ := json.Marshal(c)
		if _, err := tx.Exec(`INSERT INTO changes(scan_id,type,entity_id,data) VALUES(?,?,?,?)`, sc.ID, c.Type, c.EntityID, string(b)); err != nil {
			return err
		}
	}
	if err := replaceCurrent(tx, final); err != nil {
		return err
	}
	return tx.Commit()
}

// FailScan marks a scan as failed.
func (s *Store) FailScan(id string) error {
	_, err := s.db.Exec(`UPDATE scans SET status='failed', finished_at=? WHERE id=?`, now(), id)
	return err
}

func replaceCurrent(tx *sql.Tx, inv contracts.Inventory) error {
	if _, err := tx.Exec(`DELETE FROM entities`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM edges`); err != nil {
		return err
	}
	for _, e := range inv.Entities {
		b, _ := json.Marshal(e)
		if _, err := tx.Exec(`INSERT INTO entities(id,kind,name,origin,status,data) VALUES(?,?,?,?,?,?)`, e.ID, e.Kind, e.Name, e.Origin, e.Status, string(b)); err != nil {
			return err
		}
	}
	for _, e := range inv.Edges {
		b, _ := json.Marshal(e)
		if _, err := tx.Exec(`INSERT INTO edges(id,data) VALUES(?,?)`, e.ID, string(b)); err != nil {
			return err
		}
	}
	return nil
}

// ReplaceCurrent rewrites the materialized inventory (after manual edits).
func (s *Store) ReplaceCurrent(inv contracts.Inventory) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := replaceCurrent(tx, inv); err != nil {
		return err
	}
	return tx.Commit()
}

type ScanRow struct {
	contracts.Scan
	Seq    int    `json:"seq"`
	Status string `json:"status"`
}

const scanCols = `id,seq,schema_version,started_at,finished_at,os,actor,probe_versions,status`

func scanScan(r interface{ Scan(...any) error }) (ScanRow, error) {
	var sr ScanRow
	var st, fin sql.NullString
	err := r.Scan(&sr.ID, &sr.Seq, &sr.SchemaVersion, &st, &fin, &sr.OS, &sr.Actor, &sr.ProbeVersions, &sr.Status)
	sr.Started, sr.Finished = parseTS(st), parseTS(fin)
	return sr, err
}

// Scans lists scans, oldest first.
func (s *Store) Scans() ([]ScanRow, error) {
	rows, err := s.db.Query(`SELECT ` + scanCols + ` FROM scans ORDER BY seq`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScanRow
	for rows.Next() {
		sr, err := scanScan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sr)
	}
	return out, rows.Err()
}

func (s *Store) GetScan(id string) (ScanRow, error) {
	sr, err := scanScan(s.db.QueryRow(`SELECT `+scanCols+` FROM scans WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return sr, fmt.Errorf("scan %s: %w", id, ErrNotFound)
	}
	return sr, err
}

// LatestCompleteScan returns the most recent completed scan.
func (s *Store) LatestCompleteScan() (ScanRow, error) {
	sr, err := scanScan(s.db.QueryRow(`SELECT ` + scanCols + ` FROM scans WHERE status='complete' ORDER BY seq DESC LIMIT 1`))
	if errors.Is(err, sql.ErrNoRows) {
		return sr, fmt.Errorf("no completed scan: %w", ErrNotFound)
	}
	return sr, err
}

// Detected returns the detected-only inventory stored with a scan.
func (s *Store) Detected(scanID string) (contracts.Inventory, error) {
	var inv contracts.Inventory
	var raw sql.NullString
	if err := s.db.QueryRow(`SELECT detected_json FROM scans WHERE id=?`, scanID).Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return inv, ErrNotFound
		}
		return inv, err
	}
	if !raw.Valid {
		return inv, ErrNotFound
	}
	err := json.Unmarshal([]byte(raw.String), &inv)
	return inv, err
}

// Snapshot returns the final inventory recorded for a scan.
func (s *Store) Snapshot(scanID string) (contracts.Inventory, error) {
	inv := contracts.Inventory{SchemaVersion: contracts.SchemaVersion, ScanID: scanID}
	var err error
	if inv.Entities, err = queryJSON[contracts.Entity](s.db, `SELECT data FROM scan_entities WHERE scan_id=? ORDER BY entity_id`, scanID); err != nil {
		return inv, err
	}
	if inv.Edges, err = queryJSON[contracts.Edge](s.db, `SELECT data FROM scan_edges WHERE scan_id=? ORDER BY edge_id`, scanID); err != nil {
		return inv, err
	}
	inv.Coverage, err = s.Coverage(scanID)
	return inv, err
}

func (s *Store) Coverage(scanID string) ([]contracts.CoverageEntry, error) {
	rows, err := s.db.Query(`SELECT scanner,scope,status,reason FROM coverage WHERE scan_id=? ORDER BY scanner,scope`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []contracts.CoverageEntry{}
	for rows.Next() {
		var c contracts.CoverageEntry
		if err := rows.Scan(&c.Scanner, &c.Scope, &c.Status, &c.Reason); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Current returns the materialized current inventory.
func (s *Store) Current() (contracts.Inventory, error) {
	inv := contracts.Inventory{SchemaVersion: contracts.SchemaVersion}
	var err error
	if inv.Entities, err = queryJSON[contracts.Entity](s.db, `SELECT data FROM entities ORDER BY kind, name, id`); err != nil {
		return inv, err
	}
	if inv.Edges, err = queryJSON[contracts.Edge](s.db, `SELECT data FROM edges ORDER BY id`); err != nil {
		return inv, err
	}
	if sc, err := s.LatestCompleteScan(); err == nil {
		inv.ScanID = sc.ID
		inv.Coverage, err = s.Coverage(sc.ID)
		if err != nil {
			return inv, err
		}
	} else {
		inv.Coverage = []contracts.CoverageEntry{}
	}
	return inv, nil
}

// Changes returns change events of scans after sinceScanID (all when empty).
func (s *Store) Changes(sinceScanID string) ([]contracts.ChangeEvent, error) {
	since := 0
	if sinceScanID != "" {
		sc, err := s.GetScan(sinceScanID)
		if err != nil {
			return nil, err
		}
		since = sc.Seq
	}
	return queryJSON[contracts.ChangeEvent](s.db, `SELECT c.data FROM changes c JOIN scans s ON s.id=c.scan_id WHERE s.seq > ? ORDER BY s.seq, c.id`, since)
}

func queryJSON[T any](db *sql.DB, q string, args ...any) ([]T, error) {
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var v T
		if err := json.Unmarshal([]byte(raw), &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ---- manual entries ----

func (s *Store) ManualEntries() ([]contracts.ManualEntry, error) {
	return queryJSON[contracts.ManualEntry](s.db, `SELECT data FROM manual_entries ORDER BY id`)
}

func (s *Store) GetManual(id string) (contracts.ManualEntry, error) {
	var raw string
	var m contracts.ManualEntry
	err := s.db.QueryRow(`SELECT data FROM manual_entries WHERE id=?`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return m, ErrNotFound
	}
	if err != nil {
		return m, err
	}
	err = json.Unmarshal([]byte(raw), &m)
	return m, err
}

func (s *Store) PutManual(m contracts.ManualEntry, actor string) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO manual_entries(id,data,created_at,updated_at,actor) VALUES(?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at, actor=excluded.actor`,
		m.ID, string(b), ts(m.CreatedAt), ts(m.UpdatedAt), actor)
	return err
}

func (s *Store) DeleteManual(id string) error {
	res, err := s.db.Exec(`DELETE FROM manual_entries WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- annotations ----

func (s *Store) Annotations() (map[string]contracts.Annotation, error) {
	list, err := queryJSON[contracts.Annotation](s.db, `SELECT data FROM annotations`)
	if err != nil {
		return nil, err
	}
	out := make(map[string]contracts.Annotation, len(list))
	for _, a := range list {
		out[a.EntityID] = a
	}
	return out, nil
}

func (s *Store) PutAnnotation(a contracts.Annotation, actor string) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO annotations(entity_id,data,updated_at,actor) VALUES(?,?,?,?)
		ON CONFLICT(entity_id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at, actor=excluded.actor`, a.EntityID, string(b), now(), actor)
	return err
}
