package store

import (
	"context"
	"database/sql"
	"slices"
	"strconv"
	"time"

	"yamori/internal/query"
)

// Activity is one entry in the history of an alert.
type Activity struct {
	ID      int64     `json:"id"`
	AlertID string    `json:"alert_id"`
	Time    time.Time `json:"time"`
	Actor   string    `json:"actor"`
	Kind    string    `json:"kind"` // comment, status or assign
	Text    string    `json:"text"`
}

// Change describes what to do with a set of alerts. Nil fields stay as they are.
type Change struct {
	Status   *string
	Assignee *string
	Comment  string // recorded once, on the first alert
}

// UpdateAlerts applies a change to all alerts or, if one does not exist, to none. Only real
// changes are written to the history, all with the same time so they can be shown as one.
func (s *Store) UpdateAlerts(ctx context.Context, ids []string, c Change, by string) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UnixMicro()
	note := func(id, kind, text string) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO activity(alert_id,ts,actor,kind,text) VALUES(?,?,?,?,?)`, id, now, by, kind, text)
		return err
	}
	for i, id := range ids {
		var status, assignee string
		if err := tx.QueryRowContext(ctx, `SELECT status,assignee FROM alerts WHERE id=?`, id).Scan(&status, &assignee); err == sql.ErrNoRows {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if c.Status != nil && *c.Status != status {
			status = *c.Status
			if err := note(id, "status", status); err != nil {
				return err
			}
		}
		if c.Assignee != nil && *c.Assignee != assignee {
			assignee = *c.Assignee
			if err := note(id, "assign", assignee); err != nil {
				return err
			}
		}
		if c.Comment != "" && i == 0 {
			if err := note(id, "comment", c.Comment); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE alerts SET status=?, assignee=? WHERE id=?`, status, assignee, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// History returns the activity of a set of alerts, oldest first.
func (s *Store) History(ctx context.Context, ids []string) ([]Activity, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id,alert_id,ts,actor,kind,text FROM activity WHERE alert_id IN (SELECT value FROM json_each(?)) ORDER BY ts,id`, toJSON(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Activity{}
	for rows.Next() {
		var a Activity
		var ts int64
		if err := rows.Scan(&a.ID, &a.AlertID, &ts, &a.Actor, &a.Kind, &a.Text); err != nil {
			return nil, err
		}
		a.Time = time.UnixMicro(ts).UTC()
		out = append(out, a)
	}
	return out, rows.Err()
}

// HostRecord is a machine that has sent or been named in logs.
type HostRecord struct {
	Name      string    `json:"name"`
	Product   string    `json:"product"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Events    int64     `json:"events"`
}

func (s *Store) Hosts(ctx context.Context) ([]HostRecord, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT name,product,first_seen,last_seen,events FROM hosts ORDER BY last_seen DESC LIMIT 2000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HostRecord{}
	for rows.Next() {
		var h HostRecord
		var first, last int64
		if err := rows.Scan(&h.Name, &h.Product, &first, &last, &h.Events); err != nil {
			return nil, err
		}
		h.FirstSeen, h.LastSeen = time.UnixMicro(first).UTC(), time.UnixMicro(last).UTC()
		out = append(out, h)
	}
	return out, rows.Err()
}

// Facet lists the most common values of one field.
type Facet struct {
	Field  string  `json:"field"`
	Values []Count `json:"values"`
}

// Summary describes all events that match a search.
type Summary struct {
	Total   int     `json:"total"`
	Buckets []int   `json:"buckets"`
	Facets  []Facet `json:"facets"`
	Sampled int     `json:"sampled"` // facets are counted on this many of the newest matches

	Since *time.Time `json:"since,omitempty"` // set if older events were not counted
}

const facetSample = 10_000

// Summarize counts matches over time and finds common values. Counting covers every match,
// the values only the newest ones. When the budget is used up, Since tells how far it got.
func (s *Store) Summarize(ctx context.Context, f query.Filter, from, to time.Time, n int, budget time.Duration) (*Summary, error) {
	out := &Summary{Buckets: make([]int, n), Facets: []Facet{}}
	timed, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	lo := from.UnixMicro()
	width := max(1, (to.UnixMicro()-lo+int64(n)-1)/int64(n))
	fields := []string{"host", "product", "service", "user", "src_ip", "outcome"}
	seen := make([]map[string]int, len(fields))
	vals, ptrs := make([]string, len(fields)), make([]any, len(fields))
	for i := range fields {
		seen[i], ptrs[i] = map[string]int{}, &vals[i]
	}
	sample := func(where string, args []any) error {
		rows, err := s.r.QueryContext(timed, `SELECT IFNULL(host,''),IFNULL(product,''),IFNULL(service,''),IFNULL(user,''),IFNULL(src_ip,''),IFNULL(json_extract(fields,'$.outcome'),'')
			FROM events WHERE `+where+` ORDER BY ts DESC, seq DESC LIMIT `+strconv.Itoa(facetSample-out.Sampled), args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				return err
			}
			out.Sampled++
			for i, v := range vals {
				if v != "" {
					seen[i][v]++
				}
			}
		}
		return rows.Err()
	}
	// The newest slice comes first, so that the recent part is there when the time runs out.
	for i := n - 1; i >= 0; i-- {
		start, end := lo+int64(i)*width, min(lo+int64(i+1)*width, to.UnixMicro())
		if start >= end {
			continue
		}
		where, args := timeRange(time.UnixMicro(start), time.UnixMicro(end))
		where += " AND " + f.SQL
		args = append(args, f.Args...)
		err := s.r.QueryRowContext(timed, `SELECT COUNT(*) FROM events WHERE `+where, args...).Scan(&out.Buckets[i])
		if err == nil && out.Buckets[i] > 0 && out.Sampled < facetSample {
			err = sample(where, args)
		}
		if err != nil && timed.Err() != nil && ctx.Err() == nil {
			since := time.UnixMicro(end).UTC()
			out.Since, out.Buckets[i] = &since, 0
			break
		}
		if err != nil {
			return nil, err
		}
		out.Total += out.Buckets[i]
	}
	for i, name := range fields {
		var top []Count
		for k, c := range seen[i] {
			top = append(top, Count{k, c})
		}
		slices.SortFunc(top, func(a, b Count) int {
			if a.Count != b.Count {
				return b.Count - a.Count
			}
			if a.Key < b.Key {
				return -1
			}
			return 1
		})
		if len(top) > 0 {
			out.Facets = append(out.Facets, Facet{name, top[:min(6, len(top))]})
		}
	}
	return out, nil
}

// SavedSearch is a named query shared by everyone who can sign in.
type SavedSearch struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Query     string `json:"query"`
	CreatedBy string `json:"created_by"`
}

func (s *Store) SavedSearches(ctx context.Context) ([]SavedSearch, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id,name,query,created_by FROM searches ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SavedSearch{}
	for rows.Next() {
		var x SavedSearch
		if err := rows.Scan(&x.ID, &x.Name, &x.Query, &x.CreatedBy); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *Store) SaveSearch(ctx context.Context, x SavedSearch) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO searches(name,query,created_by) VALUES(?,?,?)`, x.Name, x.Query, x.CreatedBy)
	return err
}

func (s *Store) DeleteSearch(ctx context.Context, id int64) error {
	return affected(s.w.ExecContext(ctx, `DELETE FROM searches WHERE id=?`, id))
}

// TouchToken remembers when a sender last delivered events.
func (s *Store) TouchToken(ctx context.Context, hash string, at time.Time) error {
	_, err := s.w.ExecContext(ctx, `UPDATE tokens SET last_event=? WHERE hash=? AND last_event<?`, at.UnixMicro(), hash, at.Add(-10*time.Second).UnixMicro())
	return err
}

// CustomRule is a rule written in the browser.
type CustomRule struct {
	ID        string    `json:"id"`
	Source    string    `json:"source"`
	UpdatedBy string    `json:"updated_by"`
	Updated   time.Time `json:"updated"`
}

func (s *Store) CustomRules(ctx context.Context) ([]CustomRule, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id,source,updated_by,updated FROM custom_rules ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CustomRule{}
	for rows.Next() {
		var c CustomRule
		var ts int64
		if err := rows.Scan(&c.ID, &c.Source, &c.UpdatedBy, &ts); err != nil {
			return nil, err
		}
		c.Updated = time.UnixMicro(ts).UTC()
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) SaveCustomRule(ctx context.Context, c CustomRule) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO custom_rules(id,source,updated_by,updated) VALUES(?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET source=excluded.source, updated_by=excluded.updated_by, updated=excluded.updated`,
		c.ID, c.Source, c.UpdatedBy, time.Now().UnixMicro())
	return err
}

func (s *Store) DeleteCustomRule(ctx context.Context, id string) error {
	if _, err := s.w.ExecContext(ctx, `DELETE FROM disabled_rules WHERE id=?`, id); err != nil {
		return err
	}
	return affected(s.w.ExecContext(ctx, `DELETE FROM custom_rules WHERE id=?`, id))
}

// DisabledRules maps the ID of each rule that is switched off to who did it.
func (s *Store) DisabledRules(ctx context.Context) (map[string]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id,disabled_by FROM disabled_rules`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, by string
		if err := rows.Scan(&id, &by); err != nil {
			return nil, err
		}
		out[id] = by
	}
	return out, rows.Err()
}

func (s *Store) SetRuleEnabled(ctx context.Context, id string, on bool, by string) (err error) {
	if on {
		_, err = s.w.ExecContext(ctx, `DELETE FROM disabled_rules WHERE id=?`, id)
	} else {
		_, err = s.w.ExecContext(ctx, `INSERT OR IGNORE INTO disabled_rules(id,disabled_by,ts) VALUES(?,?,?)`, id, by, time.Now().UnixMicro())
	}
	return err
}

// RuleHits counts the alerts of each rule since a time.
func (s *Store) RuleHits(ctx context.Context, from time.Time) (map[string]int, error) {
	cs, err := s.counts(ctx, `SELECT rule_id, COUNT(*) FROM alerts WHERE last_seen>=? GROUP BY 1`, from.UnixMicro())
	out := map[string]int{}
	for _, c := range cs {
		out[c.Key] = c.Count
	}
	return out, err
}
