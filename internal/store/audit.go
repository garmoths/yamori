package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"time"
)

// AuditEntry records one security-relevant action.
type AuditEntry struct {
	Seq    int64     `json:"seq"`
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Target string    `json:"target"`
	Detail string    `json:"detail"`
	IP     string    `json:"ip"`
	mac    string
}

func loadKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		b = make([]byte, 32)
		rand.Read(b)
		return b, os.WriteFile(path, b, 0o600)
	}
	if err == nil && len(b) != 32 {
		err = errors.New("unexpected length")
	}
	return b, err
}

// seal computes the MAC of an entry chained to its predecessor. Editing, removing or
// reordering rows breaks the chain for anyone who does not hold the key file.
func (s *Store) seal(prev string, e *AuditEntry) string {
	m := hmac.New(sha256.New, s.auditKey)
	write := func(v string) { // length-prefixed so that fields cannot be shifted
		binary.Write(m, binary.BigEndian, uint32(len(v)))
		m.Write([]byte(v))
	}
	write(prev)
	binary.Write(m, binary.BigEndian, e.Seq)
	binary.Write(m, binary.BigEndian, e.Time.UnixMicro())
	for _, v := range []string{e.Actor, e.Action, e.Target, e.Detail, e.IP} {
		write(v)
	}
	return hex.EncodeToString(m.Sum(nil))
}

// Audit appends an entry to the tamper-evident log.
func (s *Store) Audit(ctx context.Context, actor, action, target, detail, ip string) error {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	var seq int64
	var prev string
	err := s.w.QueryRowContext(ctx, `SELECT seq, mac FROM audit ORDER BY seq DESC LIMIT 1`).Scan(&seq, &prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	e := &AuditEntry{Seq: seq + 1, Time: time.Now().UTC().Truncate(time.Microsecond), Actor: actor, Action: action, Target: target, Detail: detail, IP: ip}
	_, err = s.w.ExecContext(ctx, `INSERT INTO audit(seq,ts,actor,action,target,detail,ip,mac) VALUES(?,?,?,?,?,?,?,?)`,
		e.Seq, e.Time.UnixMicro(), actor, action, target, detail, ip, s.seal(prev, e))
	return err
}

// AuditLog returns the newest entries first.
func (s *Store) AuditLog(ctx context.Context, limit int) ([]AuditEntry, error) {
	return s.auditRows(ctx, `ORDER BY seq DESC LIMIT ?`, limit)
}

func (s *Store) auditRows(ctx context.Context, tail string, args ...any) ([]AuditEntry, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT seq,ts,actor,action,target,detail,ip,mac FROM audit `+tail, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		var ts int64
		if err := rows.Scan(&e.Seq, &ts, &e.Actor, &e.Action, &e.Target, &e.Detail, &e.IP, &e.mac); err != nil {
			return nil, err
		}
		e.Time = time.UnixMicro(ts).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// VerifyAudit walks the chain and returns its length and head. Removing entries from the
// very end leaves a valid shorter chain, so compare the head with one recorded elsewhere.
func (s *Store) VerifyAudit(ctx context.Context) (n int64, head string, err error) {
	for {
		rows, err := s.auditRows(ctx, `WHERE seq > ? ORDER BY seq LIMIT 1000`, n)
		if err != nil {
			return n, head, err
		}
		if len(rows) == 0 {
			return n, head, nil
		}
		for i := range rows {
			e := &rows[i]
			if want := s.seal(head, e); e.Seq != n+1 || !hmac.Equal([]byte(want), []byte(e.mac)) {
				return n, head, fmt.Errorf("audit chain broken at entry %d", n+1)
			}
			n, head = e.Seq, e.mac
		}
	}
}
