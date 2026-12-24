package auth

import (
	"testing"
	"time"
)

// Test vectors from RFC 6238, appendix B, cut to six digits.
func TestTOTPVectors(t *testing.T) {
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := totp([]byte("12345678901234567890"), at/totpStep); got != want {
			t.Errorf("at %d: %s, want %s", at, got, want)
		}
	}
}

func TestCheckTOTP(t *testing.T) {
	s := NewTOTPSecret()
	key, _ := b32.DecodeString(s)
	now := time.Unix(1_800_000_000, 0)
	step := now.Unix() / totpStep
	for d := int64(-3); d <= 3; d++ {
		got, ok := CheckTOTP(s, totp(key, step+d), now)
		if want := d >= -1 && d <= 1; ok != want || ok && got != step+d {
			t.Errorf("offset %d: step %d, ok %v", d, got, ok)
		}
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if _, ok := CheckTOTP(s, bad, now); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, ok := CheckTOTP("", totp(nil, step), now); ok {
		t.Error("an empty secret accepts codes")
	}
	if !ValidTOTPSecret(s) || ValidTOTPSecret("ABC") || ValidTOTPSecret("not base32!") {
		t.Error("ValidTOTPSecret")
	}
}
