package api

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"yamori/internal/auth"
	"yamori/internal/detect"
	"yamori/internal/pipeline"
	"yamori/internal/ruleset"
	"yamori/internal/store"
)

const testPassword = "a long test passphrase"

// Hashing once keeps the suite fast; Argon2 is slow by design.
var testHash = sync.OnceValue(func() string { return auth.HashPassword(testPassword) })

type env struct {
	t     *testing.T
	srv   *Server
	http  *httptest.Server
	store *store.Store
	pipe  *pipeline.Pipeline
}

func setup(t *testing.T, extra ...string) *env {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{"r.yml": {Data: []byte("title: SSH failure\nid: r\nlevel: high\nlogsource: {service: sshd}\ndetection: {s: {outcome: failure}, condition: s}\n")}}
	m, e, err := ruleset.Load(context.Background(), files, st, extra...)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(Config{}, st)
	p := pipeline.New(detect.New(e), st, 100, srv.Notify)
	if err := srv.Attach(p, m); err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv)
	hash := testHash()
	for _, role := range []string{"viewer", "analyst", "admin"} {
		if err := st.AddUser(context.Background(), role, hash, role); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { srv.Shutdown(); hs.Close(); p.Close(); st.Close() })
	return &env{t, srv, hs, st, p}
}

type client struct {
	*http.Client
	e *env
}

// as returns a client with a ready session. TestLogin covers the real sign-in.
func (e *env) as(user string) *client {
	e.t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &client{&http.Client{Jar: jar, Timeout: 10 * time.Second}, e}
	if user != "" {
		u, err := e.store.UserByName(context.Background(), user)
		if err != nil {
			e.t.Fatal(err)
		}
		tok := auth.NewToken("")
		if err := e.store.AddSession(context.Background(), auth.HashToken(tok), u.ID, time.Now().Add(time.Hour)); err != nil {
			e.t.Fatal(err)
		}
		at, _ := url.Parse(e.http.URL)
		jar.SetCookies(at, []*http.Cookie{{Name: "yamori", Value: tok, Path: "/"}})
	}
	return c
}

func (c *client) do(method, path, body string, hdr ...string) (int, string) {
	c.e.t.Helper()
	req, err := http.NewRequest(method, c.e.http.URL+path, strings.NewReader(body))
	if err != nil {
		c.e.t.Fatal(err)
	}
	for i := 0; i < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := c.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func (e *env) token() string {
	e.t.Helper()
	code, b := e.as("admin").do("POST", "/api/v1/tokens", `{"name":"agent"}`)
	var out struct{ Token string }
	if json.Unmarshal([]byte(b), &out); code != 201 || out.Token == "" {
		e.t.Fatalf("create token: %d %s", code, b)
	}
	return out.Token
}

func (e *env) stored(n int64) {
	e.t.Helper()
	for range 200 {
		if e.pipe.Stats.Stored.Load() >= n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.t.Fatalf("stored %d events, want %d", e.pipe.Stats.Stored.Load(), n)
}

// Every route is listed with the least role allowed, so a new route without a decision
// about permissions stands out in review.
func TestAuthorizationMatrix(t *testing.T) {
	t.Parallel()
	e := setup(t)
	clients := []*client{e.as(""), auth.Viewer: e.as("viewer"), auth.Analyst: e.as("analyst"), auth.Admin: e.as("admin")}
	for _, c := range []struct {
		method, path, body string
		need               auth.Role
	}{
		{"GET", "/api/v1/me", "", auth.Viewer}, {"GET", "/api/v1/stats", "", auth.Viewer}, {"GET", "/api/v1/events", "", auth.Viewer},
		{"GET", "/api/v1/alerts", "", auth.Viewer}, {"GET", "/api/v1/alerts/x", "", auth.Viewer}, {"GET", "/api/v1/rules", "", auth.Viewer}, {"GET", "/api/v1/incidents", "", auth.Viewer},
		{"PATCH", "/api/v1/alerts", `{"ids":["x"],"status":"open"}`, auth.Analyst}, {"POST", "/api/v1/rules/test", `{}`, auth.Analyst},
		{"GET", "/api/v1/mutes", "", auth.Viewer}, {"POST", "/api/v1/mutes", `{}`, auth.Analyst}, {"DELETE", "/api/v1/mutes/99", "", auth.Analyst},
		{"GET", "/api/v1/audit", "", auth.Admin}, {"GET", "/api/v1/tokens", "", auth.Admin}, {"POST", "/api/v1/tokens", `{}`, auth.Admin},
		{"DELETE", "/api/v1/tokens/99", "", auth.Admin}, {"GET", "/api/v1/users", "", auth.Admin}, {"POST", "/api/v1/users", `{}`, auth.Admin},
		{"DELETE", "/api/v1/users/99/mfa", "", auth.Admin}, {"POST", "/api/v1/me/password", `{}`, auth.Viewer},
		{"POST", "/api/v1/me/mfa/new", "", auth.Viewer}, {"POST", "/api/v1/me/mfa", `{}`, auth.Viewer}, {"DELETE", "/api/v1/me/mfa", `{}`, auth.Viewer},
		{"GET", "/api/v1/incidents/x", "", auth.Viewer}, {"GET", "/api/v1/people", "", auth.Viewer}, {"GET", "/api/v1/assets?kind=host", "", auth.Viewer},
		{"GET", "/api/v1/assets/host?name=x", "", auth.Viewer}, {"GET", "/api/v1/events/summary", "", auth.Viewer}, {"GET", "/api/v1/searches", "", auth.Viewer},
		{"POST", "/api/v1/searches", `{}`, auth.Analyst}, {"DELETE", "/api/v1/searches/99", "", auth.Analyst}, {"GET", "/api/v1/rules/x", "", auth.Viewer}, {"GET", "/api/v1/packs", "", auth.Viewer}, {"PUT", "/api/v1/packs", `{}`, auth.Admin}, {"POST", "/api/v1/packs/test", `{}`, auth.Admin},
		{"POST", "/api/v1/rules", `{}`, auth.Admin}, {"DELETE", "/api/v1/rules/x", "", auth.Admin}, {"PUT", "/api/v1/rules/x/enabled", `{}`, auth.Admin},
		{"PUT", "/api/v1/users/99", `{"role":"viewer"}`, auth.Admin},
		{"GET", "/api/v1/syslog", "", auth.Admin}, {"GET", "/api/v1/lists", "", auth.Viewer}, {"GET", "/api/v1/lists/matches", "", auth.Viewer}, {"POST", "/api/v1/lists", `{}`, auth.Admin}, {"DELETE", "/api/v1/lists/99", "", auth.Admin},
		{"GET", "/api/v1/status", "", auth.Viewer}, {"GET", "/api/v1/keys", "", auth.Viewer}, {"POST", "/api/v1/keys", `{}`, auth.Viewer}, {"DELETE", "/api/v1/keys/99", "", auth.Viewer},
		{"DELETE", "/api/v1/key", "", auth.Viewer}, {"POST", "/api/v1/invites", `{}`, auth.Admin},
		{"GET", "/api/v1/system", "", auth.Admin}, {"GET", "/api/v1/settings", "", auth.Admin}, {"PATCH", "/api/v1/settings", `{}`, auth.Admin}, {"POST", "/api/v1/settings/webhook/test", "", auth.Admin},
	} {
		for role, cl := range clients {
			if cl == nil { // keys with the status role have their own test
				continue
			}
			code, _ := cl.do(c.method, c.path, c.body)
			switch {
			case role == 0 && code != 401:
				t.Errorf("%s %s without session: %d", c.method, c.path, code)
			case role > 0 && auth.Role(role) < c.need && code != 403:
				t.Errorf("%s %s as role %d: %d, want 403", c.method, c.path, role, code)
			case auth.Role(role) >= c.need && (code == 401 || code == 403 || code >= 500):
				t.Errorf("%s %s as role %d: %d", c.method, c.path, role, code)
			}
		}
	}
}

func TestIngestToAlertToTriage(t *testing.T) {
	t.Parallel()
	e := setup(t)
	tok := e.token()
	an := e.as("analyst")
	line := time.Now().UTC().Format("Jan _2 15:04:05") + " web1 sshd[1]: Failed password for root from 203.0.113.9 port 5 ssh2\n"
	code, b := e.as("").do("POST", "/api/v1/ingest?format=syslog", line+"\nnot syslog <script>\n", "Authorization", "Bearer "+tok)
	if code != 202 || !strings.Contains(b, `"accepted":2,"unparsed":1`) {
		t.Fatalf("ingest: %d %s", code, b)
	}
	e.stored(2)
	_, b = an.do("GET", "/api/v1/alerts?status=open", "")
	var list struct{ Alerts []store.StoredAlert }
	if err := json.Unmarshal([]byte(b), &list); err != nil || len(list.Alerts) != 1 || list.Alerts[0].Entity["src_ip"] != "203.0.113.9" {
		t.Fatalf("alerts: %s", b)
	}
	id := list.Alerts[0].ID
	if code, b = an.do("PATCH", "/api/v1/alerts", `{"ids":["`+id+`"],"status":"resolved","assignee":"Analyst","comment":"blocked"}`); code != 200 {
		t.Errorf("triage: %d %s", code, b)
	}
	if code, _ = an.do("PATCH", "/api/v1/alerts", `{"ids":["`+id+`"],"status":"pwned"}`); code != 400 {
		t.Errorf("invalid status: %d", code)
	}
	if _, b = an.do("GET", "/api/v1/alerts/"+id, ""); !strings.Contains(b, "Failed password for root") || !strings.Contains(b, `"assignee":"analyst"`) || !strings.Contains(b, `"text":"blocked"`) {
		t.Errorf("evidence missing: %s", b)
	}
	if _, b = an.do("GET", "/api/v1/events?q=service:unparsed", ""); !strings.Contains(b, "not syslog") {
		t.Errorf("unparsed line was lost: %s", b)
	}
	if _, b = an.do("POST", "/api/v1/rules/test", `{"rule":"title: t\nid: t\ndetection: {s: {user: root}, condition: s}"}`); !strings.Contains(b, `"matched":1`) {
		t.Errorf("backtest: %s", b)
	}
	if code, _ = an.do("POST", "/api/v1/rules/test", `{"rule":"title: t"}`); code != 422 {
		t.Errorf("broken rule: %d", code)
	}
}

func TestIngestLimits(t *testing.T) {
	t.Parallel()
	e := setup(t)
	tok := "Bearer " + e.token()
	c := e.as("")
	gz := func(n int) string {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		w.Write(bytes.Repeat([]byte("a"), n))
		w.Close()
		return b.String()
	}
	for _, x := range []struct {
		name, path, body string
		hdr              []string
		want             int
	}{
		{"no token", "?format=json", "{}", nil, 401},
		{"wrong token", "?format=json", "{}", []string{"Authorization", "Bearer ymr_x"}, 401},
		{"unknown format", "?format=xml", "{}", []string{"Authorization", tok}, 400},
		{"gzip", "?format=json", gz(100), []string{"Authorization", tok, "Content-Encoding", "gzip"}, 202},
		{"gzip bomb", "?format=json", gz(20 << 20), []string{"Authorization", tok, "Content-Encoding", "gzip"}, 413},
		{"too large", "?format=json", strings.Repeat("a", maxIngest+10), []string{"Authorization", tok}, 413},
		{"more than the queue holds", "?format=json", strings.Repeat("{}\n", 101), []string{"Authorization", tok}, 429},
	} {
		if code, b := c.do("POST", "/api/v1/ingest"+x.path, x.body, x.hdr...); code != x.want {
			t.Errorf("%s: %d %s, want %d", x.name, code, b, x.want)
		}
	}
	if code, _ := e.as("admin").do("DELETE", "/api/v1/tokens/1", ""); code != 200 {
		t.Fatal("revoke failed")
	}
	if code, _ := c.do("POST", "/api/v1/ingest?format=json", "{}", "Authorization", tok); code != 401 {
		t.Errorf("revoked token still works: %d", code)
	}
}

func TestLogin(t *testing.T) {
	t.Parallel()
	e := setup(t)
	c := e.as("")
	code, b := c.do("POST", "/api/v1/login", fmt.Sprintf(`{"name":"Analyst","password":%q}`, testPassword))
	if code != 200 || strings.Contains(b, "argon2") {
		t.Fatalf("login: %d %s", code, b)
	}
	if code, b = c.do("GET", "/api/v1/me", ""); code != 200 || !strings.Contains(b, `"role":"analyst"`) {
		t.Errorf("me: %d %s", code, b)
	}
	at, _ := url.Parse(e.http.URL)
	if n := len(c.Jar.Cookies(at)); n != 1 {
		t.Errorf("%d cookies", n)
	}
}

func TestLoginProtection(t *testing.T) {
	t.Parallel()
	e := setup(t)
	c := e.as("")
	_, wrong := c.do("POST", "/api/v1/login", `{"name":"admin","password":"nope"}`)
	_, unknown := c.do("POST", "/api/v1/login", `{"name":"ghost","password":"nope"}`)
	if wrong != unknown {
		t.Errorf("responses reveal which accounts exist: %q vs %q", wrong, unknown)
	}
	code := 0
	for range 12 {
		code, _ = c.do("POST", "/api/v1/login", `{"name":"admin","password":"nope"}`)
	}
	if code != 429 {
		t.Errorf("guessing is not limited: %d", code)
	}
	if code, _ = c.do("POST", "/api/v1/login", fmt.Sprintf(`{"name":"ADMIN","password":%q}`, testPassword)); code != 429 {
		t.Errorf("limit bypassed by changing case: %d", code)
	}
}

func TestSessionLifecycle(t *testing.T) {
	t.Parallel()
	e := setup(t)
	admin, viewer := e.as("admin"), e.as("viewer")
	if code, _ := admin.do("PUT", "/api/v1/users/1", `{"role":"viewer","disabled":true}`); code != 200 {
		t.Fatal("could not disable user")
	}
	if code, _ := viewer.do("GET", "/api/v1/me", ""); code != 401 {
		t.Errorf("disabled user still has access: %d", code)
	}
	if code, _ := admin.do("PUT", "/api/v1/users/3", `{"role":"viewer"}`); code != 409 {
		t.Errorf("last admin was demoted: %d", code)
	}
	if code, _ := admin.do("GET", "/api/v1/me", ""); code != 200 {
		t.Errorf("refused change still ended the session: %d", code)
	}
	admin.do("POST", "/api/v1/logout", "")
	if code, _ := admin.do("GET", "/api/v1/me", ""); code != 401 {
		t.Errorf("session survives logout: %d", code)
	}
}

func TestCrossSiteRequestsAreRefused(t *testing.T) {
	t.Parallel()
	e := setup(t)
	admin := e.as("admin")
	if code, _ := admin.do("POST", "/api/v1/tokens", `{"name":"x"}`, "Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site"); code != 403 {
		t.Errorf("cross-site POST: %d", code)
	}
	res, err := admin.Get(e.http.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe") {
		t.Errorf("weak CSP: %q", csp)
	}
}

func TestClientIP(t *testing.T) {
	t.Parallel()
	s := &Server{cfg: Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}}
	for _, c := range []struct{ remote, xff, want string }{
		{"203.0.113.1:5", "1.1.1.1", "203.0.113.1"}, // untrusted peer cannot set it
		{"10.0.0.1:5", "1.1.1.1, 198.51.100.7", "198.51.100.7"},
		{"10.0.0.1:5", "1.1.1.1, 198.51.100.7, 10.0.0.2", "198.51.100.7"},
		{"10.0.0.1:5", "", "10.0.0.1"},
		{"10.0.0.1:5", "junk", "10.0.0.1"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		r.Header.Set("X-Forwarded-For", c.xff)
		if got := s.clientIP(r); got != c.want {
			t.Errorf("%+v: got %s", c, got)
		}
	}
}

func TestStreamDeliversAlerts(t *testing.T) {
	t.Parallel()
	e := setup(t)
	v := e.as("viewer")
	res, err := v.Get(e.http.URL + "/api/v1/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	sc := bufio.NewScanner(res.Body)
	sc.Scan() // the server has registered the client once this arrives
	e.srv.Notify([]detect.Alert{{ID: "live", Title: "line\nbreak"}})
	for sc.Scan() {
		if data, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
			var a detect.Alert
			if json.Unmarshal([]byte(data), &a) != nil || a.ID != "live" {
				t.Errorf("got %q", data)
			}
			return
		}
	}
	t.Error("stream ended without the alert")
}

func TestSlowStreamClientIsDropped(t *testing.T) {
	t.Parallel()
	h := newHub()
	c, _ := h.join()
	h.publish(make([]detect.Alert, 100)) // must not block
	n := 0
	for range c {
		n++
	}
	if n != 64 || len(h.clients) != 0 {
		t.Errorf("received %d, %d clients left", n, len(h.clients))
	}
	h.leave(c) // closing twice would panic
}

func TestBatchWithTooManyLinesIsRefusedEarly(t *testing.T) {
	t.Parallel()
	e := setup(t)
	code, b := e.as("").do("POST", "/api/v1/ingest?format=json", strings.Repeat("{}\n", maxLines+1), "Authorization", "Bearer "+e.token())
	if code != 413 {
		t.Errorf("%d %s, want 413 before the events are built", code, b)
	}
}

func TestAgentsCannotImpersonateYamori(t *testing.T) {
	t.Parallel()
	e := setup(t)
	e.as("").do("POST", "/api/v1/ingest?format=json", `{"logsource":{"product":"Yamori","service":"auth"},"outcome":"failure","agent":"someone-else"}`, "Authorization", "Bearer "+e.token())
	e.stored(1)
	v := e.as("viewer")
	if _, b := v.do("GET", "/api/v1/events?q=product:yamori", ""); !strings.Contains(b, `"events":[]`) {
		t.Errorf("forged internal event was accepted: %s", b)
	}
	if _, b := v.do("GET", "/api/v1/events?q=agent:agent", ""); !strings.Contains(b, `"agent":"agent"`) {
		t.Errorf("events do not record the token that sent them: %s", b)
	}
}

func TestStreamOutlivesReadTimeout(t *testing.T) {
	t.Parallel()
	e := setup(t)
	hs := httptest.NewUnstartedServer(e.srv)
	hs.Config.ReadTimeout = 200 * time.Millisecond
	hs.Start()
	t.Cleanup(func() { e.srv.Shutdown(); hs.Close() })
	c := e.as("viewer")
	req, _ := http.NewRequest("GET", hs.URL+"/api/v1/stream", nil)
	at, _ := url.Parse(e.http.URL)
	for _, k := range c.Jar.Cookies(at) {
		req.AddCookie(k)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	sc := bufio.NewScanner(res.Body)
	sc.Scan()
	time.Sleep(600 * time.Millisecond)
	e.srv.Notify([]detect.Alert{{ID: "late"}})
	for sc.Scan() {
		if strings.Contains(sc.Text(), "late") {
			return
		}
	}
	t.Error("the read timeout closed the stream")
}

func TestRepeatedBatchIsStoredOnce(t *testing.T) {
	t.Parallel()
	e := setup(t)
	c, tok := e.as(""), "Bearer "+e.token()
	stream := strings.Repeat("ab", 16)
	post := func(tok, offset, body string) int {
		code, _ := c.do("POST", "/api/v1/ingest?format=json", body, "Authorization", tok, "Yamori-Stream", stream, "Yamori-Offset", offset)
		return code
	}
	for range 2 {
		if code := post(tok, "0", "{\"n\":1}\n\n{\"n\":2}\n"); code != 202 {
			t.Fatalf("status %d", code)
		}
	}
	post(tok, "9", "{\"n\":2}\n{\"n\":3}\n") // overlaps: the blank line takes one byte, so n=2 starts at 9
	if n := e.pipe.Stats.Stored.Load(); n != 3 {
		t.Errorf("stored %d events, want 3", n)
	}
	if post("Bearer "+e.token(), "0", "{}\n"); e.pipe.Stats.Stored.Load() != 4 {
		t.Error("the same stream name under another token was treated as a repeat")
	}
	for _, bad := range []string{"-1", "x", "99999999999999999999"} {
		if code := post(tok, bad, "{}\n"); code != 400 {
			t.Errorf("offset %s: %d", bad, code)
		}
	}
}

func TestMute(t *testing.T) {
	t.Parallel()
	e := setup(t)
	an, tok := e.as("analyst"), "Bearer "+e.token()
	n := int64(0)
	fail := func(ip string) {
		t.Helper()
		line := time.Now().Format("Jan _2 15:04:05") + " h sshd[1]: Failed password for root from " + ip + " port 5 ssh2\n"
		if code, b := e.as("").do("POST", "/api/v1/ingest?format=syslog", line, "Authorization", tok); code != 202 {
			t.Fatalf("%d %s", code, b)
		}
		n++
		e.stored(n)
	}
	alerts := func() (out []store.StoredAlert) {
		t.Helper()
		_, b := an.do("GET", "/api/v1/alerts", "")
		var l struct{ Alerts []store.StoredAlert }
		if err := json.Unmarshal([]byte(b), &l); err != nil {
			t.Fatal(err)
		}
		return l.Alerts
	}
	fail("192.0.2.1")
	id := alerts()[0].ID
	for _, bad := range []string{`{"alert":"%s","field":"src_ip","days":7}`, `{"alert":"%s","reason":"x","days":900}`, `{"alert":"%s","reason":"x","days":7,"field":"nope"}`} {
		if code, _ := an.do("POST", "/api/v1/mutes", fmt.Sprintf(bad, id)); code != 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}
	if code, b := an.do("POST", "/api/v1/mutes", fmt.Sprintf(`{"alert":%q,"field":"src_ip","reason":"our scanner","days":7}`, id)); code != 201 {
		t.Fatalf("%d %s", code, b)
	}
	fail("192.0.2.1")
	fail("192.0.2.2")
	got := alerts()
	if len(got) != 2 || got[0].Count+got[1].Count != 2 {
		t.Errorf("muted address still alerts, or another one was hidden: %+v", got)
	}
	if _, b := an.do("GET", "/api/v1/mutes", ""); !strings.Contains(b, `"hits":1`) || !strings.Contains(b, `"created_by":"analyst"`) {
		t.Errorf("mutes: %s", b)
	}
	if _, b := an.do("GET", "/api/v1/events?q=src_ip:192.0.2.1", ""); strings.Count(b, `"id"`) != 2 {
		t.Error("muting must not drop events")
	}
	an.do("DELETE", "/api/v1/mutes/1", "")
	fail("192.0.2.1")
	total := 0
	for _, a := range alerts() {
		total += a.Count
	}
	if total != 4 { // the folded alert carries its true count again
		t.Errorf("total count %d after unmuting, want 4", total)
	}
}

func TestRulePack(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "community")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := range 250 {
		text := fmt.Sprintf("title: Extra %d\nid: x%d\ntags: [attack.stealth]\nlogsource: {product: windows}\ndetection: {s: {a: b}, condition: s}\n", i, i)
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprint(i, ".yml")), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := setup(t, dir).as("viewer")
	for _, encoding := range []string{"gzip", "identity"} {
		code, b := c.do("GET", "/api/v1/rules", "", "Accept-Encoding", encoding)
		if encoding == "gzip" {
			z, err := gzip.NewReader(strings.NewReader(b))
			if err != nil {
				t.Fatal(err)
			}
			plain, err := io.ReadAll(z)
			if err != nil {
				t.Fatal(err)
			}
			b = string(plain)
		}
		var out struct {
			Rules []struct {
				ID, Pack string
				Tags     []string
			}
		}
		if err := json.Unmarshal([]byte(b), &out); err != nil || code != 200 || len(out.Rules) != 251 {
			t.Fatalf("%s: %d, %d rules, %v", encoding, code, len(out.Rules), err)
		}
		for _, r := range out.Rules {
			if own := r.ID == "r"; own != (r.Pack == "") || !own && (r.Pack != "community" || r.Tags[0] != "attack.defense_evasion") {
				t.Fatalf("%+v", r)
			}
		}
	}
}
