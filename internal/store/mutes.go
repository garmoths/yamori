package store

import (
	"context"
	"sync/atomic"
	"time"

	"yamori/internal/detect"
)

// Mute hides alerts of one rule, optionally only for one address, user or host. Every mute
// has an owner, a reason and an end, and counts what it hides, so none is forgotten.
type Mute struct {
	ID        int64     `json:"id"`
	RuleID    string    `json:"rule_id"`
	RuleTitle string    `json:"rule_title"`
	Field     string    `json:"field"`
	Value     string    `json:"value"`
	Reason    string    `json:"reason"`
	CreatedBy string    `json:"created_by"`
	Expires   time.Time `json:"expires"`
	Hits      int64     `json:"hits"`
}

func (m *Mute) matches(a *detect.Alert, now time.Time) bool {
	return m.RuleID == a.RuleID && now.Before(m.Expires) && (m.Field == "" || a.Entity[m.Field] == m.Value)
}

type muteCache struct{ list atomic.Pointer[[]Mute] }

const muteCols = `id,rule_id,rule_title,field,value,reason,created_by,expires,hits`

// Mutes lists the mutes that are still active.
func (s *Store) Mutes(ctx context.Context) ([]Mute, error) {
	rows, err := s.w.QueryContext(ctx, `SELECT `+muteCols+` FROM mutes WHERE expires>? ORDER BY id DESC`, time.Now().UnixMicro())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Mute{}
	for rows.Next() {
		var m Mute
		var exp int64
		if err := rows.Scan(&m.ID, &m.RuleID, &m.RuleTitle, &m.Field, &m.Value, &m.Reason, &m.CreatedBy, &exp, &m.Hits); err != nil {
			return nil, err
		}
		m.Expires = time.UnixMicro(exp).UTC()
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) refreshMutes(ctx context.Context) error {
	ms, err := s.Mutes(ctx)
	if err == nil {
		s.mutes.list.Store(&ms)
	}
	return err
}

func (s *Store) AddMute(ctx context.Context, m Mute) error {
	if _, err := s.w.ExecContext(ctx, `INSERT INTO mutes(rule_id,rule_title,field,value,reason,created_by,expires,hits) VALUES(?,?,?,?,?,?,?,0)`,
		m.RuleID, m.RuleTitle, m.Field, m.Value, m.Reason, m.CreatedBy, m.Expires.UnixMicro()); err != nil {
		return err
	}
	return s.refreshMutes(ctx)
}

func (s *Store) DeleteMute(ctx context.Context, id int64) error {
	if err := affected(s.w.ExecContext(ctx, `DELETE FROM mutes WHERE id=?`, id)); err != nil {
		return err
	}
	return s.refreshMutes(ctx)
}

// Unmuted removes muted alerts and reports how many each mute hid.
func (s *Store) Unmuted(alerts []detect.Alert) ([]detect.Alert, map[int64]int) {
	list := s.mutes.list.Load()
	if list == nil || len(*list) == 0 || len(alerts) == 0 {
		return alerts, nil
	}
	now := time.Now()
	var kept []detect.Alert
	hidden := map[int64]int{}
next:
	for _, a := range alerts {
		for i := range *list {
			if m := &(*list)[i]; m.matches(&a, now) {
				hidden[m.ID]++
				continue next
			}
		}
		kept = append(kept, a)
	}
	return kept, hidden
}
