package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPassword(t *testing.T) {
	h := HashPassword("correct horse battery")
	if !VerifyPassword("correct horse battery", h) || VerifyPassword("correct horse batterz", h) {
		t.Error("verification is wrong")
	}
	if h == HashPassword("correct horse battery") {
		t.Error("salt is not random")
	}
	for _, bad := range []string{"", "$argon2id$v=19$m=1,t=0,p=1$AAAA$AAAA", "$argon2id$v=19$m=99999999,t=1,p=1$AAAA$AAAAAAAAAAAAAAAAAAAAAAAA",
		h[:strings.LastIndex(h, "$")+1]} {
		if VerifyPassword("", bad) {
			t.Errorf("malformed hash accepted: %q", bad)
		}
	}
	if CheckPolicy("short") == nil || CheckPolicy(strings.Repeat("x", 300)) == nil || CheckPolicy("ğüşiöçğüşiöç") != nil {
		t.Error("policy is wrong")
	}
}

func TestLimiter(t *testing.T) {
	now := time.Unix(0, 0)
	l := NewLimiter(2, time.Minute)
	l.now = func() time.Time { return now }
	for i, want := range []bool{true, true, false} {
		if got := l.Allow("a"); got != want {
			t.Errorf("attempt %d allowed = %v", i+1, got)
		}
	}
	if !l.Allow("b") {
		t.Error("limit is not per key")
	}
	now = now.Add(time.Minute)
	if !l.Allow("a") {
		t.Error("window did not reset")
	}
}
