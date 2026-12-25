package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"yamori/internal/auth"
	"yamori/internal/detect"
	"yamori/internal/store"
)

func (c *client) key(role string) string {
	c.e.t.Helper()
	code, b := c.do("POST", "/api/v1/keys", `{"name":"k","role":"`+role+`","days":1}`)
	var out struct{ Key string }
	if json.Unmarshal([]byte(b), &out); code != 201 || !strings.HasPrefix(out.Key, "ymk_") {
		c.e.t.Fatalf("create key: %d %s", code, b)
	}
	return out.Key
}

func TestKeyRights(t *testing.T) {
	t.Parallel()
	e := setup(t)
	nobody := e.as("")
	try := func(key, method, path, body string) int {
		code, _ := nobody.do(method, path, body, "Authorization", "Bearer "+key)
		return code
	}
	keys := map[string]string{}
	for _, r := range []string{"status", "viewer", "analyst"} {
		keys[r] = e.as("admin").key(r)
	}
	for _, c := range []struct {
		method, path, body      string
		status, viewer, analyst int
	}{
		{"GET", "/api/v1/status", "", 200, 200, 200}, {"GET", "/api/v1/me", "", 200, 200, 200},
		{"GET", "/api/v1/alerts", "", 403, 200, 200}, {"GET", "/api/v1/events", "", 403, 200, 200}, {"GET", "/api/v1/stats", "", 403, 200, 200},
		{"PATCH", "/api/v1/alerts", `{"ids":["x"],"status":"open"}`, 403, 403, 404},
		// A key never administers and never makes itself permanent, even if an admin owns it.
		{"GET", "/api/v1/users", "", 403, 403, 403}, {"POST", "/api/v1/tokens", `{"name":"x"}`, 403, 403, 403}, {"POST", "/api/v1/invites", `{"machines":1}`, 403, 403, 403},
		{"POST", "/api/v1/keys", `{"name":"x","role":"status"}`, 403, 403, 403}, {"GET", "/api/v1/keys", "", 403, 403, 403},
		{"POST", "/api/v1/me/password", `{}`, 403, 403, 403}, {"POST", "/api/v1/me/mfa/new", "", 403, 403, 403}, {"POST", "/api/v1/logout", "", 403, 403, 403},
	} {
		for role, want := range map[string]int{"status": c.status, "viewer": c.viewer, "analyst": c.analyst} {
			if got := try(keys[role], c.method, c.path, c.body); got != want {
				t.Errorf("%s %s with a %s key: %d, want %d", c.method, c.path, role, got, want)
			}
		}
	}
	for _, bad := range []string{"", "ymk_x", strings.TrimPrefix(keys["viewer"], "ymk_"), e.token()} {
		if got := try(bad, "GET", "/api/v1/status", ""); got != 401 {
			t.Errorf("key %q: %d", bad, got)
		}
	}
	// A valid session does not help a request that also carries a wrong key.
	if code, _ := e.as("admin").do("GET", "/api/v1/users", "", "Authorization", "Bearer ymk_x"); code != 401 {
		t.Errorf("wrong key with a session: %d", code)
	}
	if got := try(keys["viewer"], "DELETE", "/api/v1/key", ""); got != 200 || try(keys["viewer"], "GET", "/api/v1/me", "") != 401 {
		t.Errorf("a returned key still works")
	}
}

func TestKeyOwners(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx := context.Background()
	viewer, admin := e.as("viewer"), e.as("admin")
	if code, _ := viewer.do("POST", "/api/v1/keys", `{"name":"x","role":"analyst"}`); code != 403 {
		t.Errorf("a viewer created an analyst key: %d", code)
	}
	for _, in := range []string{`{"name":"x","role":"admin"}`, `{"name":"x","role":""}`, `{"name":"a b","role":"status"}`, `{"name":"x","role":"status","days":-1}`} {
		if code, _ := admin.do("POST", "/api/v1/keys", in); code != 400 {
			t.Errorf("%s: %d", in, code)
		}
	}
	mine, theirs := viewer.key("viewer"), admin.key("status")
	list := func(c *client) (out struct{ Keys []store.Key }) {
		_, b := c.do("GET", "/api/v1/keys", "")
		if strings.Contains(b, "ymk_") || strings.Contains(b, auth.HashToken(mine)) {
			t.Error("the list shows a secret")
		}
		json.Unmarshal([]byte(b), &out)
		return out
	}
	if a, b := list(viewer).Keys, list(admin).Keys; len(a) != 1 || a[0].User != "viewer" || len(b) != 2 {
		t.Errorf("viewer sees %+v, admin sees %+v", a, b)
	}
	for _, k := range list(admin).Keys {
		if k.User == "admin" {
			if code, _ := viewer.do("DELETE", "/api/v1/keys/"+itoa(k.ID), ""); code != 404 {
				t.Errorf("a viewer deleted the key of an admin: %d", code)
			}
		}
	}
	works := func(key string) bool {
		code, _ := e.as("").do("GET", "/api/v1/status", "", "Authorization", "Bearer "+key)
		return code == 200
	}
	if !works(mine) || !works(theirs) {
		t.Fatal("new keys do not work")
	}
	u, err := e.store.UserByName(ctx, "viewer")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.UpdateUser(ctx, u.ID, "viewer", true, ""); err != nil {
		t.Fatal(err)
	}
	if works(mine) {
		t.Error("the key of a blocked user still works")
	}
	if err := e.store.AddKey(ctx, "old", auth.HashToken("ymk_old"), 3, "viewer", time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if works("ymk_old") {
		t.Error("an expired key works")
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

// The role of a key shrinks with the role of its owner.
func TestKeyFollowsRole(t *testing.T) {
	t.Parallel()
	e := setup(t)
	k := e.as("analyst").key("analyst")
	u, _ := e.store.UserByName(context.Background(), "analyst")
	if err := e.store.UpdateUser(context.Background(), u.ID, "viewer", false, ""); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.as("").do("PATCH", "/api/v1/alerts", `{"ids":["x"],"status":"open"}`, "Authorization", "Bearer "+k); code != 403 {
		t.Errorf("%d", code)
	}
}

func TestStatusHidesDetails(t *testing.T) {
	t.Parallel()
	e := setup(t)
	line := time.Now().UTC().Format(time.RFC3339) + " secret-host sshd[1]: Failed password for secret-user from 203.0.113.9 port 5 ssh2\n"
	if code, b := e.as("").do("POST", "/api/v1/ingest?format=syslog", line, "Authorization", "Bearer "+e.token()); code != 202 {
		t.Fatalf("%d %s", code, b)
	}
	ctx, now := context.Background(), time.Now()
	for i := range 7 {
		level := "high"
		if i == 0 { // the oldest, and still the first in the list
			level = "critical"
		}
		at := now.Add(time.Duration(i-20) * time.Minute)
		if err := e.store.Save(ctx, nil, []detect.Alert{{ID: "x" + itoa(int64(i)), RuleID: "r", Title: "Made up " + level, Level: level, Count: 1, FirstSeen: at, LastSeen: at}}, nil); err != nil {
			t.Fatal(err)
		}
	}
	k := e.as("admin").key("status")
	_, b := e.as("").do("GET", "/api/v1/status", "", "Authorization", "Bearer "+k)
	if !strings.Contains(b, `"state":"critical"`) || !strings.Contains(b, `"high":7`) || !strings.Contains(b, "SSH failure") || !strings.Contains(b, `"urgent":[{"id":"x0"`) || strings.Count(b, `"title"`) != 5 || !strings.Contains(b, `"sending":1`) {
		t.Errorf("%s", b)
	}
	for _, s := range []string{"secret", "203.0.113.9"} {
		if strings.Contains(b, s) {
			t.Errorf("the status shows %q: %s", s, b)
		}
	}
}

func TestFraming(t *testing.T) {
	t.Parallel()
	e := setup(t)
	policy := func(path string) string {
		res, err := http.Get(e.http.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		_, after, _ := strings.Cut(res.Header.Get("Content-Security-Policy"), "frame-ancestors ")
		return after
	}
	if a, b := policy("/"), policy("/widget.html"); a != "'none'" || b != "'self'" {
		t.Errorf("before: %q, %q", a, b)
	}
	admin := e.as("admin")
	for _, bad := range []string{"https://a.example/path", "javascript:alert(1)", "https://a.example; script-src *", "*", "https://*", "https://a.example\\n'unsafe-inline'"} {
		if code, _ := admin.do("PATCH", "/api/v1/settings", `{"frames":"`+bad+`"}`); code != 400 {
			t.Errorf("%q: %d", bad, code)
		}
	}
	if code, b := admin.do("PATCH", "/api/v1/settings", `{"frames":"https://panel.example.com/, http://10.0.0.5:8080"}`); code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	if a, b := policy("/"), policy("/widget.html"); a != "'none'" || b != "'self' https://panel.example.com http://10.0.0.5:8080" {
		t.Errorf("after: %q, %q", a, b)
	}
}

func TestJoin(t *testing.T) {
	t.Parallel()
	e := setup(t)
	admin, nobody := e.as("admin"), e.as("")
	code, b := admin.do("POST", "/api/v1/invites", `{"machines":2}`)
	var inv struct{ Code string }
	if json.Unmarshal([]byte(b), &inv); code != 201 || inv.Code == "" {
		t.Fatalf("%d %s", code, b)
	}
	join := func(code, name, old string) (int, string) {
		in, _ := json.Marshal(map[string]string{"code": code, "name": name, "replaces": old})
		n, b := nobody.do("POST", "/api/v1/join", string(in))
		var out struct{ Token string }
		json.Unmarshal([]byte(b), &out)
		return n, out.Token
	}
	beat := func(tok string) int {
		n, _ := nobody.do("POST", "/api/v1/heartbeat", "", "Authorization", "Bearer "+tok)
		return n
	}
	n, first := join(strings.ToLower(inv.Code), "web1", "")
	if n != 201 || beat(first) != 204 {
		t.Fatalf("join: %d", n)
	}
	if n, _ := join(inv.Code, "bad name", ""); n != 400 {
		t.Errorf("bad name: %d", n)
	}
	// Joining again replaces the token of the same machine.
	n, second := join(inv.Code, "web1", first)
	if n != 201 || beat(second) != 204 || beat(first) != 401 {
		t.Errorf("second join: %d", n)
	}
	if n, _ := join(inv.Code, "web2", ""); n != 403 {
		t.Errorf("used up code: %d", n)
	}
	if err := e.store.AddInvite(context.Background(), auth.HashToken("OLD"), time.Now().Add(-time.Second), 1); err != nil {
		t.Fatal(err)
	}
	if n, _ := join("OLD", "web2", ""); n != 403 {
		t.Errorf("expired code: %d", n)
	}
	for range 5 {
		n, _ = join("WRONG", "web2", "")
	}
	if n != 429 {
		t.Errorf("guessing codes is not slowed down: %d", n)
	}
	for _, in := range []string{`{"machines":0}`, `{"machines":101}`} {
		if n, _ := admin.do("POST", "/api/v1/invites", in); n != 400 {
			t.Errorf("%s: %d", in, n)
		}
	}
}

func TestDownload(t *testing.T) {
	t.Parallel()
	e := setup(t)
	_, b := e.as("admin").do("POST", "/api/v1/invites", `{"machines":1}`)
	var inv struct{ Code string }
	json.Unmarshal([]byte(b), &inv)
	get := func(name, code string) int {
		n, _ := e.as("").do("GET", "/download/"+name, "", "Yamori-Code", code)
		return n
	}
	if n := get("yamori-linux-amd64", ""); n != 403 {
		t.Errorf("without a code: %d", n)
	}
	for _, name := range []string{"yamori.db", "..%2f..%2fyamori.db", "yamori-linux-mips"} {
		if n := get(name, inv.Code); n != 404 {
			t.Errorf("%s: %d", name, n)
		}
	}
	if n, b := e.as("").do("GET", "/install.sh", ""); n != 200 || !strings.HasPrefix(b, "#!/bin/sh") {
		t.Errorf("install.sh: %d", n)
	}
}
