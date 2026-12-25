// Package auth provides password hashing, token generation and rate limiting.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Role is ordered: a higher role includes the lower ones.
type Role int

const (
	Status Role = iota + 1 // API keys only: numbers for a panel, no log content
	Viewer
	Analyst
	Admin
)

// ParseRole returns 0 for unknown names, which no permission check accepts.
func ParseRole(s string) Role {
	switch s {
	case "viewer":
		return Viewer
	case "analyst":
		return Analyst
	case "admin":
		return Admin
	}
	return 0
}

// Argon2id parameters follow the OWASP minimum (19 MiB, 2 passes, 1 lane).
const (
	argonTime   = 2
	argonMemory = 19 * 1024
	argonLanes  = 1
	saltLen     = 16
	keyLen      = 32
)

// hashing limits concurrent Argon2 runs, since each one holds 19 MiB.
var hashing = make(chan struct{}, 4)

func derive(pw string, salt []byte, t, m uint32, p uint8, n uint32) []byte {
	hashing <- struct{}{}
	defer func() { <-hashing }()
	return argon2.IDKey([]byte(pw), salt, t, m, p, n)
}

// CheckPolicy enforces length only, in line with NIST SP 800-63B.
func CheckPolicy(pw string) error {
	if n := utf8.RuneCountInString(pw); n < 12 || len(pw) > 256 {
		return errors.New("password must have at least 12 characters and at most 256 bytes")
	}
	return nil
}

// HashPassword returns a PHC-formatted Argon2id hash.
func HashPassword(pw string) string {
	salt := make([]byte, saltLen)
	rand.Read(salt)
	e := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonLanes,
		e(salt), e(derive(pw, salt, argonTime, argonMemory, argonLanes, keyLen)))
}

// VerifyPassword compares in constant time.
func VerifyPassword(pw, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || t < 1 || p < 1 || m > 1<<20 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) < 16 {
		return false
	}
	return subtle.ConstantTimeCompare(derive(pw, salt, t, m, p, uint32(len(want))), want) == 1
}

var dummy = sync.OnceValue(func() string { return HashPassword("no such account") })

// VerifyDummy spends the same time as a real check so that response time does not
// reveal whether an account exists.
func VerifyDummy(pw string) { VerifyPassword(pw, dummy()) }

// NewToken returns a random 256-bit secret with a recognizable prefix.
func NewToken(prefix string) string {
	b := make([]byte, 32)
	rand.Read(b)
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// HashToken is what gets stored. A fast hash is enough because tokens have full entropy.
func HashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

// Limiter allows a number of attempts per key in a fixed window.
type Limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string]*attempts
	now    func() time.Time
}

type attempts struct {
	n     int
	reset time.Time
}

const maxLimiterKeys = 100_000

func NewLimiter(max int, window time.Duration) *Limiter {
	return &Limiter{max: max, window: window, hits: map[string]*attempts{}, now: time.Now}
}

// Allow records an attempt and reports whether it is within the limit.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	a := l.hits[key]
	if a == nil || !now.Before(a.reset) {
		if a == nil && len(l.hits) >= maxLimiterKeys {
			for k, v := range l.hits {
				if !now.Before(v.reset) {
					delete(l.hits, k)
				}
			}
			if len(l.hits) >= maxLimiterKeys {
				return false // fail closed while under a distributed attack
			}
		}
		a = &attempts{reset: now.Add(l.window)}
		l.hits[key] = a
	}
	a.n++
	return a.n <= l.max
}

// Reset forgets a key after a successful login.
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	delete(l.hits, key)
	l.mu.Unlock()
}

// SetupCode returns a random code that is short enough to copy by hand: 60 bits, and guesses
// are rate limited.
func SetupCode() string {
	c := rand.Text()
	return c[:4] + "-" + c[4:8] + "-" + c[8:12]
}
