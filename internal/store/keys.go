package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Key gives a program access in the name of a user, with the same or fewer rights.
type Key struct {
	ID       int64      `json:"id"`
	Name     string     `json:"name"`
	User     string     `json:"user"`
	Role     string     `json:"role"` // status, viewer or analyst
	Created  time.Time  `json:"created"`
	Expires  *time.Time `json:"expires"`
	LastUsed *time.Time `json:"last_used"`
}

func instant(us int64) *time.Time {
	if us == 0 {
		return nil
	}
	t := time.UnixMicro(us).UTC()
	return &t
}

// AddKey stores a key. A zero expires means that it stays valid until it is deleted.
func (s *Store) AddKey(ctx context.Context, name, hash string, user int64, role string, expires time.Time) error {
	until := int64(0)
	if !expires.IsZero() {
		until = expires.UnixMicro()
	}
	_, err := s.w.ExecContext(ctx, `INSERT INTO api_keys(name,hash,user_id,role,created,expires) VALUES(?,?,?,?,?,?)`,
		name, hash, user, role, time.Now().UnixMicro(), until)
	return err
}

// Keys lists the keys of one user, or of everyone for user 0.
func (s *Store) Keys(ctx context.Context, user int64) ([]Key, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT k.id,k.name,u.name,k.role,k.created,k.expires,k.last_used FROM api_keys k JOIN users u ON u.id=k.user_id
		WHERE ?1=0 OR k.user_id=?1 ORDER BY k.id DESC`, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Key{}
	for rows.Next() {
		var k Key
		var created, expires, used int64
		if err := rows.Scan(&k.ID, &k.Name, &k.User, &k.Role, &created, &expires, &used); err != nil {
			return nil, err
		}
		k.Created, k.Expires, k.LastUsed = *instant(created), instant(expires), instant(used)
		out = append(out, k)
	}
	return out, rows.Err()
}

// KeyUser returns the owner of a valid key, with the role of the key. Blocking the owner stops
// the key as well.
func (s *Store) KeyUser(ctx context.Context, hash string) (u User, keyRole string, err error) {
	var id int64
	err = s.r.QueryRowContext(ctx, `SELECT user_id,name,role FROM api_keys WHERE hash=? AND (expires=0 OR expires>?)`, hash, time.Now().UnixMicro()).Scan(&id, &u.Key, &keyRole)
	if errors.Is(err, sql.ErrNoRows) {
		return u, "", ErrNotFound
	} else if err != nil {
		return u, "", err
	}
	name := u.Key
	u, err = scanUser(s.r.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id=? AND disabled=0`, id))
	u.Key = name
	return u, keyRole, err
}

func (s *Store) TouchKey(ctx context.Context, hash string, at time.Time) error {
	_, err := s.w.ExecContext(ctx, `UPDATE api_keys SET last_used=? WHERE hash=?`, at.UnixMicro(), hash)
	return err
}

// DeleteKey deletes a key of one user, or of anyone for user 0, and returns its name.
func (s *Store) DeleteKey(ctx context.Context, id, user int64) (name string, err error) {
	err = s.w.QueryRowContext(ctx, `DELETE FROM api_keys WHERE id=?1 AND (?2=0 OR user_id=?2) RETURNING name`, id, user).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return name, err
}

func (s *Store) DeleteKeyByHash(ctx context.Context, hash string) error {
	return affected(s.w.ExecContext(ctx, `DELETE FROM api_keys WHERE hash=?`, hash))
}

// ReplaceToken revokes the former token of a machine that has a new one.
func (s *Store) ReplaceToken(ctx context.Context, hash string) error {
	return affected(s.w.ExecContext(ctx, `UPDATE tokens SET revoked=1 WHERE hash=?`, hash))
}

// CountEvents counts events since a point in time.
func (s *Store) CountEvents(ctx context.Context, from time.Time) (n int, err error) {
	err = s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE ts>=?`, from.UnixMicro()).Scan(&n)
	return n, err
}

// AddInvite stores a code with which machines get an ingest token.
func (s *Store) AddInvite(ctx context.Context, hash string, expires time.Time, uses int) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO invites(hash,expires,uses) VALUES(?,?,?)`, hash, expires.UnixMicro(), uses)
	return err
}

// Invited reports whether a code is valid, without using it up.
func (s *Store) Invited(ctx context.Context, hash string) error {
	var n int
	err := s.r.QueryRowContext(ctx, `SELECT uses FROM invites WHERE hash=? AND expires>? AND uses>0`, hash, time.Now().UnixMicro()).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return err
}

// Join uses an invite once and stores the token of the new machine, or neither.
func (s *Store) Join(ctx context.Context, invite, name, token string) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UnixMicro()
	if _, err := tx.ExecContext(ctx, `DELETE FROM invites WHERE expires<=? OR uses<=0`, now); err != nil {
		return err
	}
	if err := affected(tx.ExecContext(ctx, `UPDATE invites SET uses=uses-1 WHERE hash=?`, invite)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO tokens(name,hash,created) VALUES(?,?,?)`, name, token, now); err != nil {
		return err
	}
	return tx.Commit()
}
