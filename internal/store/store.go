// Package store persists events, alerts and accounts in SQLite.
package store

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"modernc.org/sqlite"

	"yamori/internal/detect"
	"yamori/internal/event"
	"yamori/internal/query"
)

var ErrNotFound = errors.New("not found")

func init() {
	sqlite.MustRegisterDeterministicScalarFunction("in_net", 2, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		text, _ := args[0].(string)
		network, _ := args[1].(string)
		if text == "" || text[0] != ':' && (text[0] < '0' || text[0] > '9') && !strings.Contains(text, ":") {
			return int64(0), nil
		}
		ip, err1 := netip.ParseAddr(text)
		net, err2 := netip.ParsePrefix(network)
		if err1 == nil && err2 == nil && net.Contains(ip.Unmap().WithZone("")) {
			return int64(1), nil
		}
		return int64(0), nil
	})
}

const schema = `
CREATE TABLE IF NOT EXISTS events (
	seq INTEGER PRIMARY KEY,
	id TEXT NOT NULL UNIQUE,
	ts INTEGER NOT NULL,
	received INTEGER NOT NULL,
	product TEXT COLLATE NOCASE, service TEXT COLLATE NOCASE, category TEXT COLLATE NOCASE,
	host TEXT COLLATE NOCASE,
	message TEXT NOT NULL,
	fields TEXT NOT NULL,
	src_ip TEXT COLLATE NOCASE GENERATED ALWAYS AS (json_extract(fields, '$.src_ip')) VIRTUAL,
	user TEXT COLLATE NOCASE GENERATED ALWAYS AS (json_extract(fields, '$.user')) VIRTUAL
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts, seq);
CREATE INDEX IF NOT EXISTS events_src ON events(src_ip, ts) WHERE src_ip IS NOT NULL;
CREATE INDEX IF NOT EXISTS events_user ON events(user, ts) WHERE user IS NOT NULL;
CREATE TABLE IF NOT EXISTS evidence (
	seq INTEGER PRIMARY KEY,
	id TEXT NOT NULL UNIQUE,
	ts INTEGER NOT NULL,
	received INTEGER NOT NULL,
	product TEXT, service TEXT, category TEXT, host TEXT,
	message TEXT NOT NULL,
	fields TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS logins (
	account TEXT NOT NULL, network TEXT NOT NULL,
	first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
	PRIMARY KEY (account, network)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS alerts (
	id TEXT PRIMARY KEY,
	rule_id TEXT NOT NULL, title TEXT NOT NULL, level TEXT NOT NULL, kind TEXT NOT NULL,
	tags TEXT NOT NULL, host TEXT NOT NULL, entity TEXT NOT NULL,
	first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, count INTEGER NOT NULL,
	event_ids TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'open', assignee TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS alerts_seen ON alerts(last_seen);
CREATE TABLE IF NOT EXISTS activity (
	id INTEGER PRIMARY KEY,
	alert_id TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
	ts INTEGER NOT NULL,
	actor TEXT NOT NULL, kind TEXT NOT NULL, text TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS activity_alert ON activity(alert_id);
CREATE TABLE IF NOT EXISTS hosts (
	name TEXT PRIMARY KEY COLLATE NOCASE,
	product TEXT NOT NULL,
	first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, events INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS searches (
	id INTEGER PRIMARY KEY,
	name TEXT NOT NULL, query TEXT NOT NULL, created_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS custom_rules (
	id TEXT PRIMARY KEY,
	source TEXT NOT NULL, updated_by TEXT NOT NULL, updated INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS disabled_rules (
	id TEXT PRIMARY KEY,
	disabled_by TEXT NOT NULL, ts INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS threat_lists (
	id INTEGER PRIMARY KEY,
	name TEXT NOT NULL UNIQUE COLLATE NOCASE,
	items TEXT NOT NULL, count INTEGER NOT NULL,
	updated_by TEXT NOT NULL, updated INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
	name TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS streams (
	id TEXT PRIMARY KEY,
	position INTEGER NOT NULL,
	updated INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mutes (
	id INTEGER PRIMARY KEY,
	rule_id TEXT NOT NULL, rule_title TEXT NOT NULL,
	field TEXT NOT NULL, value TEXT NOT NULL,
	reason TEXT NOT NULL, created_by TEXT NOT NULL,
	expires INTEGER NOT NULL, hits INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
	id INTEGER PRIMARY KEY,
	name TEXT NOT NULL UNIQUE COLLATE NOCASE,
	password TEXT NOT NULL,
	role TEXT NOT NULL CHECK (role IN ('viewer','analyst','admin')),
	disabled INTEGER NOT NULL DEFAULT 0,
	created INTEGER NOT NULL,
	totp TEXT NOT NULL DEFAULT '',
	totp_step INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
	hash TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
	id INTEGER PRIMARY KEY,
	name TEXT NOT NULL,
	hash TEXT NOT NULL UNIQUE,
	created INTEGER NOT NULL,
	revoked INTEGER NOT NULL DEFAULT 0,
	heartbeat INTEGER NOT NULL DEFAULT 0,
	silent INTEGER NOT NULL DEFAULT 0,
	last_event INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS api_keys (
	id INTEGER PRIMARY KEY,
	name TEXT NOT NULL,
	hash TEXT NOT NULL UNIQUE,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	role TEXT NOT NULL CHECK (role IN ('status','viewer','analyst')),
	created INTEGER NOT NULL,
	expires INTEGER NOT NULL,
	last_used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS invites (
	hash TEXT PRIMARY KEY,
	expires INTEGER NOT NULL,
	uses INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
	seq INTEGER PRIMARY KEY,
	ts INTEGER NOT NULL,
	actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, detail TEXT NOT NULL, ip TEXT NOT NULL,
	mac TEXT NOT NULL
);`

// Store uses one writer connection and a pool of read-only ones, which matches SQLite's
// single-writer model and keeps searches from blocking ingestion.
type Store struct {
	dir       string
	w, r      *sql.DB
	mutes     muteCache
	auditMu   sync.Mutex
	auditKey  []byte
	secretKey []byte
}

// Open creates the data directory if needed and opens the database inside it.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	key, err := loadKey(filepath.Join(dir, "audit.key"))
	if err != nil {
		return nil, fmt.Errorf("audit key: %w", err)
	}
	secretKey, err := loadKey(filepath.Join(dir, "secret.key"))
	if err != nil {
		return nil, fmt.Errorf("secret key: %w", err)
	}
	file := filepath.Join(dir, "yamori.db")
	f, err := os.OpenFile(file, os.O_CREATE|os.O_RDWR, 0o600) // logs are sensitive: owner only
	if err != nil {
		return nil, err
	}
	f.Close()
	open := func(extra string) (*sql.DB, error) {
		return sql.Open("sqlite", (&url.URL{Scheme: "file", Path: file}).String()+
			"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"+extra)
	}
	s := &Store{dir: dir, auditKey: key, secretKey: secretKey}
	if s.w, err = open("&_pragma=journal_mode(WAL)&_txlock=immediate"); err != nil {
		return nil, err
	}
	s.w.SetMaxOpenConns(1)
	if _, err = s.w.Exec(schema); err != nil {
		s.w.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	if err = upgrade(s.w); err != nil {
		s.w.Close()
		return nil, fmt.Errorf("upgrade: %w", err)
	}
	if s.r, err = open("&_pragma=query_only(1)"); err != nil {
		s.w.Close()
		return nil, err
	}
	s.r.SetMaxOpenConns(8)
	if err := s.refreshMutes(context.Background()); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// upgrade adds columns that databases from earlier versions lack.
func upgrade(db *sql.DB) error {
	for _, c := range [][3]string{{"tokens", "heartbeat", "INTEGER NOT NULL DEFAULT 0"}, {"tokens", "silent", "INTEGER NOT NULL DEFAULT 0"},
		{"tokens", "last_event", "INTEGER NOT NULL DEFAULT 0"}, {"tokens", "version", "TEXT NOT NULL DEFAULT ''"}, {"alerts", "assignee", "TEXT NOT NULL DEFAULT ''"},
		{"users", "totp", "TEXT NOT NULL DEFAULT ''"}, {"users", "totp_step", "INTEGER NOT NULL DEFAULT 0"}} {
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info(?) WHERE name=?`, c[0], c[1]).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := db.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN ` + c[1] + ` ` + c[2]); err != nil {
				return err
			}
		}
	}
	// Earlier versions kept one note per alert. It becomes the first comment.
	var notes int
	if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('alerts') WHERE name='note'`).Scan(&notes); err != nil || notes == 0 {
		return err
	}
	_, err := db.Exec(`BEGIN;
		INSERT INTO activity(alert_id,ts,actor,kind,text) SELECT id,last_seen,updated_by,'comment',note FROM alerts WHERE note<>'';
		ALTER TABLE alerts DROP COLUMN note;
		ALTER TABLE alerts DROP COLUMN updated_by;
		COMMIT`)
	return err
}

func (s *Store) Close() error { return errors.Join(s.r.Close(), s.w.Close()) }

// Position returns how far a stream has been stored.
func (s *Store) Position(ctx context.Context, stream string) (n int64, err error) {
	err = s.r.QueryRowContext(ctx, `SELECT position FROM streams WHERE id=?`, stream).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return n, err
}

// Save writes events, alerts and stream positions in one transaction, so a position never
// claims more than what is stored.
func (s *Store) Save(ctx context.Context, evs []*event.Event, alerts []detect.Alert, positions map[string]int64) error {
	alerts, hidden := s.Unmuted(alerts)
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ins, err := tx.PrepareContext(ctx, `INSERT INTO events(id,ts,received,product,service,category,host,message,fields) VALUES(?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer ins.Close()
	for _, e := range evs {
		f, err := json.Marshal(e.Fields)
		if err != nil {
			return err
		}
		if _, err := ins.ExecContext(ctx, e.ID, e.Time.UnixMicro(), e.Received.UnixMicro(),
			e.Source.Product, e.Source.Service, e.Source.Category, e.Host, e.Message, string(f)); err != nil {
			return err
		}
	}
	hosts := map[string]*HostRecord{}
	for _, e := range evs {
		if e.Host == "" {
			continue
		}
		h := hosts[e.Host]
		if h == nil {
			h = &HostRecord{FirstSeen: e.Time, LastSeen: e.Time}
			hosts[e.Host] = h
		}
		h.Events++
		if e.Time.Before(h.FirstSeen) {
			h.FirstSeen = e.Time
		}
		if !e.Time.Before(h.LastSeen) {
			h.LastSeen = e.Time
			if e.Source.Product != "yamori" { // events about a machine do not say what it runs
				h.Product = e.Source.Product
			}
		}
	}
	for name, h := range hosts {
		if _, err := tx.ExecContext(ctx, `INSERT INTO hosts(name,product,first_seen,last_seen,events) VALUES(?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET
			product=CASE WHEN excluded.product='' THEN product ELSE excluded.product END,
			first_seen=min(first_seen,excluded.first_seen), last_seen=max(last_seen,excluded.last_seen), events=events+excluded.events`,
			name, h.Product, h.FirstSeen.UnixMicro(), h.LastSeen.UnixMicro(), h.Events); err != nil {
			return err
		}
	}
	for _, a := range alerts {
		if _, err := tx.ExecContext(ctx, `INSERT INTO alerts(id,rule_id,title,level,kind,tags,host,entity,first_seen,last_seen,count,event_ids)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
			first_seen=excluded.first_seen, last_seen=excluded.last_seen, count=excluded.count, event_ids=excluded.event_ids`,
			a.ID, a.RuleID, a.Title, a.Level, a.Kind, toJSON(a.Tags), a.Host, toJSON(a.Entity),
			a.FirstSeen.UnixMicro(), a.LastSeen.UnixMicro(), a.Count, toJSON(a.EventIDs)); err != nil {
			return err
		}
	}
	for id, n := range hidden {
		if _, err := tx.ExecContext(ctx, `UPDATE mutes SET hits=hits+? WHERE id=?`, n, id); err != nil {
			return err
		}
	}
	for id, n := range positions {
		if _, err := tx.ExecContext(ctx, `INSERT INTO streams(id,position,updated) VALUES(?,?,?)
			ON CONFLICT(id) DO UPDATE SET position=excluded.position, updated=excluded.updated`, id, n, time.Now().UnixMicro()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func toJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

// Search describes an event query. Results are newest first.
type Search struct {
	Filter   query.Filter
	From, To time.Time
	Cursor   string
	Limit    int
}

const eventCols = `seq,id,ts,received,product,service,category,host,message,fields`

// Events returns one page and the cursor of the next, empty at the end.
func (s *Store) Events(ctx context.Context, q Search) ([]*event.Event, string, error) {
	where, args := timeRange(q.From, q.To)
	where += " AND " + q.Filter.SQL
	args = append(args, q.Filter.Args...)
	if q.Cursor != "" {
		a, b, ok := strings.Cut(q.Cursor, "_")
		ts, err1 := strconv.ParseInt(a, 10, 64)
		seq, err2 := strconv.ParseInt(b, 10, 64)
		if !ok || err1 != nil || err2 != nil {
			return nil, "", errors.New("invalid cursor")
		}
		where += " AND (ts, seq) < (?, ?)"
		args = append(args, ts, seq)
	}
	rows, err := s.r.QueryContext(ctx, `SELECT `+eventCols+` FROM events WHERE `+where+` ORDER BY ts DESC, seq DESC LIMIT ?`, append(args, q.Limit+1)...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	out := []*event.Event{}
	next, last := "", ""
	for rows.Next() {
		e, seq, err := scanEvent(rows)
		if err != nil {
			return nil, "", err
		}
		if len(out) == q.Limit {
			next = last
			break
		}
		last = fmt.Sprintf("%d_%d", e.Time.UnixMicro(), seq)
		out = append(out, e)
	}
	return out, next, rows.Err()
}

func timeRange(from, to time.Time) (string, []any) {
	return "ts >= ? AND ts < ?", []any{from.UnixMicro(), to.UnixMicro()}
}

func scanEvent(rows interface{ Scan(...any) error }) (*event.Event, int64, error) {
	var e event.Event
	var seq, ts, rec int64
	var fields []byte
	if err := rows.Scan(&seq, &e.ID, &ts, &rec, &e.Source.Product, &e.Source.Service, &e.Source.Category, &e.Host, &e.Message, &fields); err != nil {
		return nil, 0, err
	}
	e.Time, e.Received = time.UnixMicro(ts).UTC(), time.UnixMicro(rec).UTC()
	dec := json.NewDecoder(bytes.NewReader(fields))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, 0, err
	}
	var err error
	e.Fields, err = event.Flatten(m)
	return &e, seq, err
}

// EventsByID returns the events that still exist, oldest first.
func (s *Store) EventsByID(ctx context.Context, ids []string) ([]*event.Event, error) {
	out := []*event.Event{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.r.QueryContext(ctx, `SELECT `+eventCols+` FROM events WHERE id IN (SELECT value FROM json_each(?1))
		UNION ALL SELECT `+eventCols+` FROM evidence WHERE id IN (SELECT value FROM json_each(?1)) ORDER BY ts, seq`, toJSON(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		e, _, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// StoredAlert adds triage state to a detection.
type StoredAlert struct {
	detect.Alert
	Status   string `json:"status"`
	Assignee string `json:"assignee"`
	Similar  int    `json:"similar,omitempty"` // alerts of the same rule that this one stands for
}

const alertCols = `id,rule_id,title,level,kind,tags,host,entity,first_seen,last_seen,count,event_ids,status,assignee`

func scanAlert(rows interface{ Scan(...any) error }, more ...any) (StoredAlert, error) {
	var a StoredAlert
	var tags, entity, ids []byte
	var first, last int64
	err := rows.Scan(append([]any{&a.ID, &a.RuleID, &a.Title, &a.Level, &a.Kind, &tags, &a.Host, &entity, &first, &last, &a.Count, &ids, &a.Status, &a.Assignee}, more...)...)
	if err != nil {
		return a, err
	}
	a.FirstSeen, a.LastSeen = time.UnixMicro(first).UTC(), time.UnixMicro(last).UTC()
	return a, errors.Join(json.Unmarshal(tags, &a.Tags), json.Unmarshal(entity, &a.Entity), json.Unmarshal(ids, &a.EventIDs))
}

// AlertQuery selects alerts. Empty fields match everything.
type AlertQuery struct {
	Status   string // a status, or "active" for open and investigating
	Level    string
	Rule     string // rule ID
	Assignee string // a user name, or "none"
	Text     string // part of the title or of an entity value
	From, To time.Time
	Limit    int
	Urgent   bool // the worst first, instead of the newest
	Fold     bool // only the newest of many alerts that one rule raised
}

// foldFrom is the number of alerts of one rule that Fold joins.
const foldFrom = 4

// OpenAlerts counts the alerts nobody has closed yet, by level.
func (s *Store) OpenAlerts(ctx context.Context) (map[string]int, error) {
	rows, err := s.r.QueryContext(ctx, "SELECT level, count(*) FROM alerts WHERE status IN ('open','investigating') GROUP BY level")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var level string
		var n int
		if err := rows.Scan(&level, &n); err != nil {
			return nil, err
		}
		out[level] = n
	}
	return out, rows.Err()
}

// Alerts lists alerts, newest first unless the query says otherwise.
func (s *Store) Alerts(ctx context.Context, q AlertQuery) ([]StoredAlert, error) {
	where, args := []string{"1"}, []any{}
	add := func(cond string, a ...any) { where, args = append(where, cond), append(args, a...) }
	switch q.Status {
	case "":
	case "active":
		add("status IN ('open','investigating')")
	default:
		add("status=?", q.Status)
	}
	if q.Level != "" {
		add("level=?", q.Level)
	}
	if q.Rule != "" {
		add("rule_id=?", q.Rule)
	}
	switch q.Assignee {
	case "":
	case "none":
		add("assignee=''")
	default:
		add("assignee=? COLLATE NOCASE", q.Assignee)
	}
	if q.Text != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(q.Text) + "%"
		add(`(title LIKE ? ESCAPE '\' OR EXISTS (SELECT 1 FROM json_each(entity) WHERE value LIKE ? ESCAPE '\'))`, like, like)
	}
	if !q.From.IsZero() {
		add("last_seen>=?", q.From.UnixMicro())
	}
	if !q.To.IsZero() {
		add("first_seen<?", q.To.UnixMicro())
	}
	from, order := `SELECT `+alertCols+`,0 AS similar FROM alerts WHERE `+strings.Join(where, " AND "), "last_seen DESC, id"
	if q.Fold {
		from = `SELECT ` + alertCols + `, iif(n<?,0,n) AS similar FROM (SELECT ` + alertCols + `, count(*) OVER (PARTITION BY rule_id) AS n,
			row_number() OVER (PARTITION BY rule_id ORDER BY last_seen DESC, id) AS k FROM alerts WHERE ` + strings.Join(where, " AND ") + `) WHERE n<? OR k=1`
		args = append(append([]any{foldFrom}, args...), foldFrom)
	}
	if q.Urgent {
		order = "CASE level WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, " + order
	}
	rows, err := s.r.QueryContext(ctx, from+` ORDER BY `+order+` LIMIT ?`, append(args, q.Limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StoredAlert{}
	for rows.Next() {
		var similar int
		a, err := scanAlert(rows, &similar)
		if err != nil {
			return nil, err
		}
		a.Similar = similar
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) Alert(ctx context.Context, id string) (StoredAlert, error) {
	a, err := scanAlert(s.r.QueryRowContext(ctx, `SELECT `+alertCols+` FROM alerts WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return a, err
}

// AlertStatuses are the allowed triage states.
var AlertStatuses = []string{"open", "investigating", "resolved", "false_positive"}

func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// PurgeAlerts deletes finished alerts older than the cutoff. Unresolved ones are kept.
func (s *Store) PurgeAlerts(ctx context.Context, before time.Time) error {
	if _, err := s.w.ExecContext(ctx, `DELETE FROM alerts WHERE last_seen<? AND status IN ('resolved','false_positive')`, before.UnixMicro()); err != nil {
		return err
	}
	_, err := s.w.ExecContext(ctx, `DELETE FROM evidence WHERE id NOT IN (SELECT value FROM alerts, json_each(alerts.event_ids))`)
	return err
}

// evict deletes the events that sel selects, at most 5000, and moves those that an alert names
// to a table of their own. An alert without its events would say nothing any more.
func (s *Store) evict(ctx context.Context, sel string, args ...any) (int64, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	sel = `SELECT seq FROM events ` + sel + ` LIMIT 5000`
	const cols = `id,ts,received,product,service,category,host,message,fields` // seq is used again when all events are gone
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO evidence(`+cols+`) SELECT `+cols+` FROM events WHERE seq IN (`+sel+`) AND id IN (SELECT id FROM temp.named) ORDER BY ts, seq`, args...); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM events WHERE seq IN (`+sel+`)`, args...)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, tx.Commit()
}

// nameEvidence collects the events that alerts name, once for a whole cleanup. There is only one
// writing connection, so the temporary table is always the same.
func (s *Store) nameEvidence(ctx context.Context) error {
	_, err := s.w.ExecContext(ctx, `CREATE TEMP TABLE IF NOT EXISTS named (id TEXT PRIMARY KEY) WITHOUT ROWID; DELETE FROM temp.named;
		INSERT OR IGNORE INTO temp.named SELECT value FROM alerts, json_each(alerts.event_ids)`)
	return err
}

// Purge deletes events and idle streams older than the cutoff in small batches so ingestion is not stalled.
func (s *Store) Purge(ctx context.Context, before time.Time) (int64, error) {
	if _, err := s.w.ExecContext(ctx, `DELETE FROM streams WHERE updated < ?`, before.UnixMicro()); err != nil {
		return 0, err
	}
	if err := s.nameEvidence(ctx); err != nil {
		return 0, err
	}
	var total int64
	for {
		n, err := s.evict(ctx, `WHERE ts < ? ORDER BY ts, seq`, before.UnixMicro())
		if err != nil {
			return total, err
		}
		if total += n; n < 5000 {
			break
		}
	}
	// A machine without events is only a name, and syslog senders choose names themselves.
	_, err := s.w.ExecContext(ctx, `DELETE FROM hosts WHERE last_seen < ?`, before.UnixMicro())
	return total, err
}

// LastBackup names the setting that holds the time of the last backup.
const LastBackup = "last_backup"

// Ping checks that the database answers.
func (s *Store) Ping(ctx context.Context) error {
	var n int
	return s.r.QueryRowContext(ctx, `SELECT count(*) FROM settings`).Scan(&n)
}

// Dir returns the data directory.
func (s *Store) Dir() string { return s.dir }

// Usage returns the bytes in use and the time of the oldest event. Deleting does not make the
// file smaller, its space is used again, so the size of the file would say too much.
func (s *Store) Usage(ctx context.Context) (used int64, oldest time.Time, err error) {
	var ts sql.NullInt64
	err = s.r.QueryRowContext(ctx, `SELECT ((SELECT page_count FROM pragma_page_count)-(SELECT freelist_count FROM pragma_freelist_count))*(SELECT page_size FROM pragma_page_size), (SELECT min(ts) FROM events)`).Scan(&used, &ts)
	if ts.Valid {
		oldest = time.UnixMicro(ts.Int64).UTC()
	}
	return used, oldest, err
}

// Shrink deletes the oldest events while more than limit bytes are in use. It then goes on to
// nine tenths of it, so that it does not have to run for every new batch. Evidence of alerts may
// take up a quarter of the space. Otherwise whoever causes many alerts could push out all else.
func (s *Store) Shrink(ctx context.Context, limit int64) (total int64, err error) {
	for goal := limit; ; goal = limit / 10 * 9 {
		used, _, err := s.Usage(ctx)
		if err == nil && used > goal && total == 0 {
			if err = s.nameEvidence(ctx); err == nil {
				_, err = s.w.ExecContext(ctx, `DELETE FROM evidence WHERE seq IN (SELECT seq FROM
					(SELECT seq, sum(length(message)+length(fields)) OVER (ORDER BY ts DESC, seq DESC) AS size FROM evidence) WHERE size > ?)`, limit/4)
			}
		}
		if err == nil && used <= goal && total > 0 {
			_, err = s.w.ExecContext(ctx, `DELETE FROM hosts WHERE last_seen < (SELECT min(ts) FROM events)`)
		}
		if err != nil || used <= goal {
			return total, err
		}
		n, err := s.evict(ctx, `ORDER BY ts, seq`)
		if err != nil {
			return total, err
		}
		if total += n; n == 0 {
			return total, nil // what is left are alerts and settings
		}
	}
}

// Count pairs a label with a number of occurrences.
type Count struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

// Stats is the data behind the overview page.
type Stats struct {
	Events     int     `json:"events"`
	Buckets    []int   `json:"buckets"`
	AlertBins  []int   `json:"alert_buckets"`
	Open       []Count `json:"open_by_level"`
	Sources    []Count `json:"top_sources"`
	Rules      []Count `json:"top_rules"`
	Techniques []Count `json:"techniques"`
}

// Stats aggregates activity in [from, to) into n equal time buckets.
func (s *Store) Stats(ctx context.Context, from, to time.Time, n int) (*Stats, error) {
	st := &Stats{Buckets: make([]int, n), AlertBins: make([]int, n)}
	width := max(1, (to.UnixMicro()-from.UnixMicro()+int64(n)-1)/int64(n))
	lo, hi := from.UnixMicro(), to.UnixMicro()
	hist := func(dst []int, q string) error {
		cs, err := s.counts(ctx, q, lo, width, hi)
		for _, c := range cs {
			if i, _ := strconv.Atoi(c.Key); i >= 0 && i < n {
				dst[i] = c.Count
			}
		}
		return err
	}
	err := errors.Join(
		hist(st.Buckets, `SELECT (ts-?1)/?2, COUNT(*) FROM events WHERE ts>=?1 AND ts<?3 GROUP BY 1`),
		hist(st.AlertBins, `SELECT (last_seen-?1)/?2, COUNT(*) FROM alerts WHERE last_seen>=?1 AND last_seen<?3 GROUP BY 1`))
	if err != nil {
		return nil, err
	}
	for _, c := range st.Buckets {
		st.Events += c
	}
	if st.Open, err = s.counts(ctx, `SELECT level, COUNT(*) FROM alerts WHERE status IN ('open','investigating') GROUP BY 1`); err != nil {
		return nil, err
	}
	if st.Sources, err = s.counts(ctx, `SELECT json_extract(entity,'$.src_ip') k, COUNT(*) FROM alerts WHERE last_seen>=? AND last_seen<? AND k IS NOT NULL GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 8`, lo, hi); err != nil {
		return nil, err
	}
	if st.Rules, err = s.counts(ctx, `SELECT title, COUNT(*) FROM alerts WHERE last_seen>=? AND last_seen<? GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 8`, lo, hi); err != nil {
		return nil, err
	}
	st.Techniques, err = s.counts(ctx, `SELECT UPPER(SUBSTR(t.value,8)), COUNT(*) FROM alerts, json_each(alerts.tags) t WHERE last_seen>=? AND last_seen<? AND t.value LIKE 'attack.t%' AND SUBSTR(t.value,9,1) BETWEEN '0' AND '9' GROUP BY 1 ORDER BY 2 DESC, 1`, lo, hi)
	return st, err
}

func (s *Store) counts(ctx context.Context, q string, args ...any) ([]Count, error) {
	rows, err := s.r.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Count{}
	for rows.Next() {
		var c Count
		if err := rows.Scan(&c.Key, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Recent returns the newest events since a time, at most limit, oldest first, and the alerts that
// are still open from that time.
func (s *Store) Recent(ctx context.Context, since time.Time, limit int) ([]*event.Event, []detect.Alert, error) {
	evs, _, err := s.Events(ctx, Search{Filter: query.Filter{SQL: "1"}, From: since, To: time.Now().Add(time.Hour), Limit: limit})
	if err != nil {
		return nil, nil, err
	}
	slices.Reverse(evs)
	stored, err := s.Alerts(ctx, AlertQuery{Status: "active", From: since, Limit: limit})
	if err != nil {
		return nil, nil, err
	}
	open := make([]detect.Alert, len(stored))
	for i, a := range stored {
		open[i] = a.Alert
	}
	return evs, open, nil
}
