package store

import (
	"context"
	"time"

	"yamori/internal/enrich"
)

// Logins returns the networks that accounts have used in the last half year and drops the others.
func (s *Store) Logins(ctx context.Context) ([]enrich.Login, error) {
	if _, err := s.w.ExecContext(ctx, `DELETE FROM logins WHERE last_seen < ?`, time.Now().AddDate(0, -6, 0).UnixMicro()); err != nil {
		return nil, err
	}
	rows, err := s.w.QueryContext(ctx, `SELECT account,network,first_seen,last_seen FROM logins`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []enrich.Login
	for rows.Next() {
		var l enrich.Login
		var first, last int64
		if err := rows.Scan(&l.Account, &l.Network, &first, &last); err != nil {
			return nil, err
		}
		l.First, l.Last = time.UnixMicro(first).UTC(), time.UnixMicro(last).UTC()
		out = append(out, l)
	}
	return out, rows.Err()
}

// SaveLogin remembers a network of an account.
func (s *Store) SaveLogin(ctx context.Context, l enrich.Login) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO logins(account,network,first_seen,last_seen) VALUES(?,?,?,?)
		ON CONFLICT(account,network) DO UPDATE SET last_seen=excluded.last_seen`, l.Account, l.Network, l.First.UnixMicro(), l.Last.UnixMicro())
	return err
}

// NameOf returns what the audit log calls an object that is about to change.
func (s *Store) NameOf(ctx context.Context, kind string, id int64) (name string, err error) {
	q := map[string]string{"user": `SELECT name FROM users WHERE id=?`, "token": `SELECT name FROM tokens WHERE id=?`, "search": `SELECT name FROM searches WHERE id=?`,
		"mute": `SELECT rule_title||iif(field='','',' ('||field||'='||value||')') FROM mutes WHERE id=?`}[kind]
	if err = s.r.QueryRowContext(ctx, q, id).Scan(&name); err != nil {
		return "", ErrNotFound
	}
	return name, nil
}
