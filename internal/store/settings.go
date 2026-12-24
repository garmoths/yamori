package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// ThreatList is a named set of indicators. The items themselves are only read by ThreatItems.
type ThreatList struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Count     int       `json:"count"`
	UpdatedBy string    `json:"updated_by"`
	Updated   time.Time `json:"updated"`
}

func (s *Store) ThreatLists(ctx context.Context) ([]ThreatList, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id,name,count,updated_by,updated FROM threat_lists ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ThreatList{}
	for rows.Next() {
		var l ThreatList
		var at int64
		if err := rows.Scan(&l.ID, &l.Name, &l.Count, &l.UpdatedBy, &at); err != nil {
			return nil, err
		}
		l.Updated = time.UnixMicro(at).UTC()
		out = append(out, l)
	}
	return out, rows.Err()
}

// ThreatItems returns the indicators of every list by name.
func (s *Store) ThreatItems(ctx context.Context) (map[string][]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT name,items FROM threat_lists`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var name, items string
		if err := rows.Scan(&name, &items); err != nil {
			return nil, err
		}
		out[name] = strings.Fields(items)
	}
	return out, rows.Err()
}

// ThreatVersion changes whenever a list does, also when another process changed it.
func (s *Store) ThreatVersion(ctx context.Context) (v string, err error) {
	err = s.r.QueryRowContext(ctx, `SELECT IFNULL(group_concat(id||':'||updated),'') FROM threat_lists`).Scan(&v)
	return v, err
}

// SaveThreatList creates a list or replaces the one with the same name.
func (s *Store) SaveThreatList(ctx context.Context, name string, items []string, by string) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO threat_lists(name,items,count,updated_by,updated) VALUES(?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET items=excluded.items, count=excluded.count, updated_by=excluded.updated_by, updated=excluded.updated`,
		name, strings.Join(items, "\n"), len(items), by, time.Now().UnixMicro())
	return err
}

// DeleteThreatList returns the name of the deleted list.
func (s *Store) DeleteThreatList(ctx context.Context, id int64) (name string, err error) {
	err = s.w.QueryRowContext(ctx, `DELETE FROM threat_lists WHERE id=? RETURNING name`, id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return name, err
}

// Setting returns "" for a setting that was never changed.
func (s *Store) Setting(ctx context.Context, name string) (v string, err error) {
	err = s.r.QueryRowContext(ctx, `SELECT value FROM settings WHERE name=?`, name).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return v, err
}

func (s *Store) SetSetting(ctx context.Context, name, value string) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO settings(name,value) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value`, name, value)
	return err
}

// SecretSetting and SetSecretSetting keep a value encrypted in the database.
func (s *Store) SecretSetting(ctx context.Context, name string) (string, error) {
	v, err := s.Setting(ctx, name)
	if err != nil || v == "" {
		return "", err
	}
	return s.decrypt(v, []byte("setting "+name))
}

func (s *Store) SetSecretSetting(ctx context.Context, name, value string) (err error) {
	if value != "" {
		if value, err = s.encrypt(value, []byte("setting "+name)); err != nil {
			return err
		}
	}
	return s.SetSetting(ctx, name, value)
}
