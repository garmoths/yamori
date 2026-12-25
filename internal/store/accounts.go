package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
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
	MFA      bool      `json:"mfa"`
	Key      string    `json:"key,omitempty"` // the API key that was used instead of a session
	totp     string    // encrypted
}

const userCols = `id,name,password,role,disabled,created,totp`

func scanUser(r interface{ Scan(...any) error }) (User, error) {
	var u User
	var created int64
	err := r.Scan(&u.ID, &u.Name, &u.Password, &u.Role, &u.Disabled, &created, &u.totp)
	u.MFA = u.totp != ""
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

	Heartbeat *time.Time `json:"heartbeat"` // nil if the sender has never given a sign of life
	LastEvent *time.Time `json:"last_event"`
	Silent    bool       `json:"silent"` // the missing heartbeat has been reported
	Version   string     `json:"version"`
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
	rows, err := s.r.QueryContext(ctx, `SELECT id,name,created,revoked,heartbeat,silent,last_event,version FROM tokens ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Token{}
	for rows.Next() {
		var t Token
		var c, beat, last int64
		if err := rows.Scan(&t.ID, &t.Name, &c, &t.Revoked, &beat, &t.Silent, &last, &t.Version); err != nil {
			return nil, err
		}
		if beat > 0 {
			at := time.UnixMicro(beat).UTC()
			t.Heartbeat = &at
		}
		if last > 0 {
			at := time.UnixMicro(last).UTC()
			t.LastEvent = &at
		}
		t.Created = time.UnixMicro(c).UTC()
		out = append(out, t)
	}
	return out, rows.Err()
}

// Heartbeat records a sign of life and reports whether the sender had been silent.
func (s *Store) Heartbeat(ctx context.Context, hash, version string, at time.Time) (name string, returned bool, err error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `SELECT name,silent FROM tokens WHERE hash=? AND revoked=0`, hash).Scan(&name, &returned)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, ErrNotFound
	} else if err != nil {
		return "", false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE tokens SET heartbeat=?, silent=0, version=? WHERE hash=?`, at.UnixMicro(), version, hash); err != nil {
		return "", false, err
	}
	return name, returned, tx.Commit()
}

// MarkSilent records that a missing heartbeat was reported, unless a new one has arrived.
func (s *Store) MarkSilent(ctx context.Context, id int64, last time.Time) error {
	_, err := s.w.ExecContext(ctx, `UPDATE tokens SET silent=1 WHERE id=? AND heartbeat=?`, id, last.UnixMicro())
	return err
}

func (s *Store) RevokeToken(ctx context.Context, id int64) error {
	return affected(s.w.ExecContext(ctx, `UPDATE tokens SET revoked=1 WHERE id=?`, id))
}

// HasUsers reports whether anyone can sign in yet.
func (s *Store) HasUsers(ctx context.Context) (ok bool, err error) {
	err = s.r.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users)`).Scan(&ok)
	return ok, err
}

// AddFirstUser creates the first administrator. It returns ErrExists once there is any user,
// also when two requests arrive at the same moment.
func (s *Store) AddFirstUser(ctx context.Context, name, hash string) error {
	res, err := s.w.ExecContext(ctx, `INSERT INTO users(name,password,role,created) SELECT ?,?,'admin',? WHERE NOT EXISTS (SELECT 1 FROM users)`,
		name, hash, time.Now().UnixMicro())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrExists
	}
	return nil
}

// Backup writes a consistent copy of the database and its keys to a new directory. It is safe
// while the server runs.
func Backup(ctx context.Context, data, to string) error {
	if _, err := os.Stat(filepath.Join(data, "yamori.db")); err != nil {
		return err
	}
	if err := os.Mkdir(to, 0o700); err != nil {
		return err // also when it exists: an older backup is never overwritten
	}
	s, err := Open(data)
	if err != nil {
		return err
	}
	defer s.Close()
	if _, err := s.w.ExecContext(ctx, `VACUUM INTO ?`, filepath.Join(to, "yamori.db")); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Join(to, "yamori.db"), 0o600); err != nil {
		return err
	}
	for _, name := range []string{"audit.key", "secret.key", "tls.key"} {
		b, err := os.ReadFile(filepath.Join(data, name))
		if name == "tls.key" && errors.Is(err, os.ErrNotExist) {
			continue // only servers that make their own certificate have one
		}
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(to, name), b, 0o600); err != nil {
			return err
		}
	}
	return s.SetSetting(ctx, LastBackup, time.Now().UTC().Format(time.RFC3339))
}
