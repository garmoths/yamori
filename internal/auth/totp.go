package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"time"

	"yamori/internal/build"
)

const totpStep = 30 // seconds, the only value every authenticator app supports

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a random 160-bit key, the size RFC 4226 recommends.
func NewTOTPSecret() string {
	b := make([]byte, 20)
	rand.Read(b)
	return b32.EncodeToString(b)
}

// ValidTOTPSecret reports whether s has the form NewTOTPSecret produces.
func ValidTOTPSecret(s string) bool {
	b, err := b32.DecodeString(s)
	return err == nil && len(b) == 20
}

func totp(key []byte, step int64) string {
	m := hmac.New(sha1.New, key) // SHA-1 is what the apps implement; HMAC does not need collision resistance
	binary.Write(m, binary.BigEndian, step)
	sum := m.Sum(nil)
	at := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[at:])&0x7fffffff)%1_000_000)
}

// CheckTOTP returns the time step a code belongs to. One step of clock difference is allowed.
// The caller must refuse a step it has seen before, or a code could be used twice.
func CheckTOTP(secret, code string, now time.Time) (step int64, ok bool) {
	key, err := b32.DecodeString(secret)
	if err != nil || len(key) == 0 {
		return 0, false
	}
	current := now.Unix() / totpStep
	for s := current - 1; s <= current+1; s++ {
		if subtle.ConstantTimeCompare([]byte(totp(key, s)), []byte(code)) == 1 {
			step, ok = s, true
		}
	}
	return step, ok
}

// TOTPURL is what an authenticator app reads from the QR code.
func TOTPURL(user, secret string) string {
	return "otpauth://totp/" + url.PathEscape(build.Name) + ":" + url.PathEscape(user) + "?" + url.Values{"secret": {secret}, "issuer": {build.Name}}.Encode()
}
