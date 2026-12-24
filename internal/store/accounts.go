package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

var (
	ErrExists    = errors.New("already exists")
	ErrLastAdmin = errors.New("the last active admin cannot be removed")
)

type User struct {
	ID       int64     `json:"id"`
	Name     string    `json:"name"`
	Role     string    `json:"role"`
	Disabled bool      `json:"disabled"`
	Created  time.Time `json:"created"`
	Password string    `json:"-"`
}

const userCols = `id,name,password,role,disabled,created`

func scanUser(r interface{ Scan(...any) error }) (User, error) {
	var u User
	var created int64
	err := r.Scan(&u.ID, &u.Name, &u.Password, &u.Role, &u.Disabled, &created)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	u.Created = time.UnixMicro(created).UTC()
	return u, err
}

func (s *Store) AddUser(ctx context.Context, name, hash, role string) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO users(name,password,role,created) VALUES(?,?,?,?)`, name, hash, role, time.Now().UnixMicro())
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return ErrExists
	}
	return err
}

func (s *Store) UserByName(ctx context.Context, name string) (User, error) {
	return scanUser(s.r.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE name=?`, name))
}

func (s *Store) Users(ctx context.Context) ([]User, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// UpdateUser changes role and state, optionally the password, and ends the user's sessions.
func (s *Store) UpdateUser(ctx context.Context, id int64, role string, disabled bool, hash string) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := affected(tx.ExecContext(ctx, `UPDATE users SET role=?, disabled=?, password=CASE WHEN ?3='' THEN password ELSE ?3 END WHERE id=?4`, role, disabled, hash, id)); err != nil {
		return err
	}
	var admins int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0`).Scan(&admins); err != nil {
		return err
	}
	if admins == 0 {
		return ErrLastAdmin
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) AddSession(ctx context.Context, hash string, user int64, expires time.Time) error {
	if _, err := s.w.ExecContext(ctx, `DELETE FROM sessions WHERE expires < ?`, time.Now().UnixMicro()); err != nil {
		return err
	}
	_, err := s.w.ExecContext(ctx, `INSERT INTO sessions(hash,user_id,expires) VALUES(?,?,?)`, hash, user, expires.UnixMicro())
	return err
}

// SessionUser resolves a live session. Role and state are read each time, so revoking
// access takes effect on the next request.
func (s *Store) SessionUser(ctx context.Context, hash string) (User, error) {
	return scanUser(s.r.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE disabled=0 AND id=(SELECT user_id FROM sessions WHERE hash=? AND expires>?)`, hash, time.Now().UnixMicro()))
}

func (s *Store) DeleteSession(ctx context.Context, hash string) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM sessions WHERE hash=?`, hash)
	return err
}

type Token struct {
	ID      int64     `json:"id"`
	Name    string    `json:"name"`
	Created time.Time `json:"created"`
	Revoked bool      `json:"revoked"`
}

func (s *Store) AddToken(ctx context.Context, name, hash string) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO tokens(name,hash,created) VALUES(?,?,?)`, name, hash, time.Now().UnixMicro())
	return err
}

// TokenName returns the name of an active ingest token.
func (s *Store) TokenName(ctx context.Context, hash string) (name string, err error) {
	err = s.r.QueryRowContext(ctx, `SELECT name FROM tokens WHERE hash=? AND revoked=0`, hash).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return name, err
}

func (s *Store) Tokens(ctx context.Context) ([]Token, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id,name,created,revoked FROM tokens ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Token{}
	for rows.Next() {
		var t Token
		var c int64
		if err := rows.Scan(&t.ID, &t.Name, &c, &t.Revoked); err != nil {
			return nil, err
		}
		t.Created = time.UnixMicro(c).UTC()
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) RevokeToken(ctx context.Context, id int64) error {
	return affected(s.w.ExecContext(ctx, `UPDATE tokens SET revoked=1 WHERE id=?`, id))
}
