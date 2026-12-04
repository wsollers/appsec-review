CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE entities(
        identity TEXT PRIMARY KEY, kind TEXT NOT NULL, native_id TEXT NOT NULL,
        name TEXT NOT NULL, text TEXT NOT NULL, payload_json TEXT NOT NULL
    ) WITHOUT ROWID;
CREATE TABLE locations(
        location_id TEXT NOT NULL, entity_id TEXT PRIMARY KEY,
        target_snapshot TEXT NOT NULL, path TEXT NOT NULL, file_sha256 TEXT NOT NULL,
        start_byte INTEGER NOT NULL, end_byte INTEGER NOT NULL,
        start_line INTEGER NOT NULL, end_line INTEGER NOT NULL,
        start_column INTEGER NOT NULL, end_column INTEGER NOT NULL,
        producer_location_json TEXT NOT NULL, mapping_method TEXT NOT NULL,
        confidence REAL NOT NULL, ambiguous INTEGER NOT NULL,
        FOREIGN KEY(entity_id) REFERENCES entities(identity)
    ) WITHOUT ROWID;
CREATE TABLE relations(
        relation_id TEXT PRIMARY KEY, kind TEXT NOT NULL, source_id TEXT NOT NULL,
        target_id TEXT NOT NULL, exact INTEGER NOT NULL, confidence REAL NOT NULL,
        ambiguity TEXT, payload_json TEXT NOT NULL
    ) WITHOUT ROWID;
CREATE TABLE coverage(
        area TEXT NOT NULL, status TEXT NOT NULL, gap TEXT,
        PRIMARY KEY(area, status, gap)
    );
CREATE VIRTUAL TABLE search_fts USING fts5(
        identity UNINDEXED, name, path, text, tokenize='unicode61'
    );
