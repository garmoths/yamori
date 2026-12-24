package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// appCode computes a code the way an authenticator app does, independent of the server code.
func appCode(secret string, offset int64) string {
	key, _ := base32.StdEncoding.DecodeString(secret)
	m := hmac.New(sha1.New, key)
	binary.Write(m, binary.BigEndian, time.Now().Unix()/30+offset)
	h := m.Sum(nil)
	o := h[19] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(h[o:o+4])&0x7fffffff)%1000000)
}

func TestTwoStepLogin(t *testing.T) {
	t.Parallel()
	e := setup(t)
	u, other := e.as("viewer"), e.as("viewer")
	login := func(code string) (int, string) {
		t.Helper()
		return e.as("").do("POST", "/api/v1/login", fmt.Sprintf(`{"name":"viewer","password":%q,"code":%q}`, testPassword, code))
	}
	_, b := u.do("POST", "/api/v1/me/mfa/new", "")
	var proposal struct {
		Secret string
		QR     []string
	}
	if err := json.Unmarshal([]byte(b), &proposal); err != nil || len(proposal.QR) < 21 || len(proposal.QR) != len(proposal.QR[0]) {
		t.Fatalf("proposal: %v %s", err, b)
	}
	enable := func(pw, code string) int {
		t.Helper()
		c, _ := u.do("POST", "/api/v1/me/mfa", fmt.Sprintf(`{"password":%q,"secret":%q,"code":%q}`, pw, proposal.Secret, code))
		return c
	}
	if c := enable("not the password", appCode(proposal.Secret, 0)); c != 403 {
		t.Errorf("wrong password: %d", c)
	}
	if c := enable(testPassword, "000000"); c != 400 {
		t.Errorf("wrong code: %d", c)
	}
	if c, _ := login(""); c != 200 {
		t.Errorf("login before it is on: %d", c)
	}
	used := appCode(proposal.Secret, 0)
	if c := enable(testPassword, used); c != 200 {
		t.Fatalf("enable: %d", c)
	}
	if c, _ := other.do("GET", "/api/v1/me", ""); c != 401 {
		t.Errorf("another session survived: %d", c)
	}
	if c, b := u.do("GET", "/api/v1/me", ""); c != 200 || !strings.Contains(b, `"mfa":true`) || strings.Contains(b, proposal.Secret) {
		t.Errorf("own session: %d %s", c, b)
	}

	if c, b := login(""); c != 401 || !strings.Contains(b, `"mfa":true`) {
		t.Errorf("without a code: %d %s", c, b)
	}
	if c, _ := login(used); c != 401 {
		t.Errorf("a used code was accepted again: %d", c)
	}
	next := appCode(proposal.Secret, 1) // one step ahead is within the allowed difference
	if c, b := login(next); c != 200 {
		t.Errorf("right code: %d %s", c, b)
	}
	if c, _ := login(next); c != 401 {
		t.Errorf("replay: %d", c)
	}
	if c, b := e.as("").do("POST", "/api/v1/login", `{"name":"viewer","password":"wrong wrong wrong"}`); c != 401 || strings.Contains(b, "mfa") {
		t.Errorf("a wrong password must not reveal two-step login: %d %s", c, b)
	}

	admin := e.as("admin")
	id, _ := e.store.UserByName(context.Background(), "viewer")
	if c, _ := admin.do("DELETE", fmt.Sprintf("/api/v1/users/%d/mfa", id.ID), ""); c != 200 {
		t.Errorf("reset: %d", c)
	}
	if c, _ := login(""); c != 200 {
		t.Errorf("login after reset: %d", c)
	}
}

func TestCodeGuessingIsLimited(t *testing.T) {
	t.Parallel()
	e := setup(t)
	u, _ := e.store.UserByName(context.Background(), "viewer")
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if err := e.store.SetMFA(context.Background(), u.ID, secret, 0, ""); err != nil {
		t.Fatal(err)
	}
	for i := range 6 {
		c, _ := e.as("").do("POST", "/api/v1/login", fmt.Sprintf(`{"name":"viewer","password":%q,"code":"x"}`, testPassword))
		if want := map[bool]int{true: 401, false: 429}[i < 5]; c != want {
			t.Errorf("attempt %d: %d, want %d", i+1, c, want)
		}
	}
	if c, _ := e.as("").do("POST", "/api/v1/login", fmt.Sprintf(`{"name":"viewer","password":%q,"code":%q}`, testPassword, appCode(secret, 0))); c != 429 {
		t.Errorf("right code while limited: %d", c)
	}
}

func TestChangePassword(t *testing.T) {
	t.Parallel()
	e := setup(t)
	u, other := e.as("viewer"), e.as("viewer")
	const next = "another long passphrase"
	for body, want := range map[string]int{
		`{"password":"wrong wrong wrong","new":"` + next + `"}`: 403,
		`{"password":"` + testPassword + `","new":"short"}`:     400,
	} {
		if c, _ := u.do("POST", "/api/v1/me/password", body); c != want {
			t.Errorf("%s: %d, want %d", body, c, want)
		}
	}
	if c, b := u.do("POST", "/api/v1/me/password", `{"password":"`+testPassword+`","new":"`+next+`"}`); c != 200 {
		t.Fatalf("%d %s", c, b)
	}
	if c, _ := other.do("GET", "/api/v1/me", ""); c != 401 {
		t.Errorf("another session survived: %d", c)
	}
	for pw, want := range map[string]int{testPassword: 401, next: 200} {
		if c, _ := e.as("").do("POST", "/api/v1/login", fmt.Sprintf(`{"name":"viewer","password":%q}`, pw)); c != want {
			t.Errorf("login: %d, want %d", c, want)
		}
	}
}
