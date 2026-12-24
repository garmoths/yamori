package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
)

// Authenticator secrets and the webhook address must be readable by the server, so they cannot
// be hashed. They are encrypted with a key kept outside the database.

func (s *Store) sealer() (cipher.AEAD, error) {
	b, err := aes.NewCipher(s.secretKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// encrypt protects text and ties it to a purpose, so that it cannot be moved to another place.
func (s *Store) encrypt(text string, purpose []byte) (string, error) {
	g, err := s.sealer()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, g.NonceSize())
	rand.Read(nonce)
	return base64.StdEncoding.EncodeToString(g.Seal(nonce, nonce, []byte(text), purpose)), nil
}

func (s *Store) decrypt(sealed string, purpose []byte) (string, error) {
	g, err := s.sealer()
	if err != nil {
		return "", err
	}
	b, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil || len(b) < g.NonceSize() {
		return "", errors.New("a stored secret is damaged")
	}
	p, err := g.Open(nil, b[:g.NonceSize()], b[g.NonceSize():], purpose)
	if err != nil {
		return "", errors.New("a stored secret cannot be decrypted: was secret.key replaced?")
	}
	return string(p), nil
}

func owner(id int64) []byte { return binary.BigEndian.AppendUint64([]byte("totp"), uint64(id)) }

// SetMFA turns on two-step login. step is the code just used, which cannot be used again.
// Every session except keep ends, in case one of them was not the user's.
func (s *Store) SetMFA(ctx context.Context, id int64, secret string, step int64, keep string) error {
	sealed, err := s.encrypt(secret, owner(id))
	if err != nil {
		return err
	}
	return s.changeLogin(ctx, id, keep, `UPDATE users SET totp=?, totp_step=? WHERE id=?`, sealed, step, id)
}

func (s *Store) ClearMFA(ctx context.Context, id int64) error {
	return affected(s.w.ExecContext(ctx, `UPDATE users SET totp='', totp_step=0 WHERE id=?`, id))
}

// SetPassword changes a password and ends every session except keep.
func (s *Store) SetPassword(ctx context.Context, id int64, hash, keep string) error {
	return s.changeLogin(ctx, id, keep, `UPDATE users SET password=? WHERE id=?`, hash, id)
}

func (s *Store) changeLogin(ctx context.Context, id int64, keep, update string, args ...any) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := affected(tx.ExecContext(ctx, update, args...)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=? AND hash<>?`, id, keep); err != nil {
		return err
	}
	return tx.Commit()
}

// MFASecret decrypts the user's authenticator secret.
func (s *Store) MFASecret(u User) (string, error) { return s.decrypt(u.totp, owner(u.ID)) }

// UseMFAStep accepts each time step once, also when two logins arrive together.
func (s *Store) UseMFAStep(ctx context.Context, id, step int64) (bool, error) {
	err := affected(s.w.ExecContext(ctx, `UPDATE users SET totp_step=? WHERE id=? AND totp_step<?`, step, id, step))
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}
