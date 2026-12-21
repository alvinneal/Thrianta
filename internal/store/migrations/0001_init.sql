CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE scans (
  id             TEXT PRIMARY KEY,
  seq            INTEGER NOT NULL UNIQUE,
  schema_version TEXT NOT NULL,
  started_at     TEXT NOT NULL,
  finished_at    TEXT,
  os             TEXT NOT NULL,
  actor          TEXT NOT NULL,
  probe_versions INTEGER NOT NULL DEFAULT 0,
  status         TEXT NOT NULL,          -- running | complete | failed
  detected_json  TEXT                    -- detected-only inventory (before manual overlay)
);

CREATE TABLE coverage (
  scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  scanner TEXT NOT NULL,
  scope   TEXT NOT NULL,
  status  TEXT NOT NULL,
  reason  TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, scanner, scope)
);

-- Final (reconciled) inventory per scan.
CREATE TABLE scan_entities (
  scan_id   TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  entity_id TEXT NOT NULL,
  data      TEXT NOT NULL,
  PRIMARY KEY (scan_id, entity_id)
);

CREATE TABLE scan_edges (
  scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  edge_id TEXT NOT NULL,
  data    TEXT NOT NULL,
  PRIMARY KEY (scan_id, edge_id)
);

-- Current materialized inventory (latest scan + manual overlay).
CREATE TABLE entities (
  id     TEXT PRIMARY KEY,
  kind   TEXT NOT NULL,
  name   TEXT NOT NULL,
  origin TEXT NOT NULL,
  status TEXT NOT NULL,
  data   TEXT NOT NULL
);
CREATE INDEX entities_kind ON entities(kind);

CREATE TABLE edges (
  id   TEXT PRIMARY KEY,
  data TEXT NOT NULL
);

CREATE TABLE changes (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id   TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  type      TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  data      TEXT NOT NULL
);
CREATE INDEX changes_scan ON changes(scan_id);

-- Manual entries are the source of truth for hand-registered entities.
-- Only `inventory remove` deletes from this table.
CREATE TABLE manual_entries (
  id         TEXT PRIMARY KEY,
  data       TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  actor      TEXT NOT NULL
);

-- User annotations (tags, notes, disabled) on detected entities.
CREATE TABLE annotations (
  entity_id  TEXT PRIMARY KEY,
  data       TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  actor      TEXT NOT NULL
);
