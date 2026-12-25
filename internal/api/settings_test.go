package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"yamori/internal/auth"
	"yamori/internal/detect"
	"yamori/internal/sigma"
	"yamori/internal/store"
	"yamori/rules"
)

func TestThreatLists(t *testing.T) {
	t.Parallel()
	e := setup(t)
	engine, err := sigma.LoadFS(rules.Files)
	if err != nil {
		t.Fatal(err)
	}
	e.pipe.SetDetector(detect.New(engine))
	admin, none, tok := e.as("admin"), e.as(""), "Bearer "+e.token()
	send := func(want int64, msg string) {
		t.Helper()
		line := fmt.Sprintf(`{"message":%q,"threat_list":"forged"}`, msg)
		if code, b := none.do("POST", "/api/v1/ingest?format=json", line, "Authorization", tok); code != 202 {
			t.Fatalf("%d %s", code, b)
		}
		e.stored(want)
	}
	alerts := func() (out []store.StoredAlert) {
		t.Helper()
		_, b := admin.do("GET", "/api/v1/alerts", "")
		var r struct{ Alerts []store.StoredAlert }
		if err := json.Unmarshal([]byte(b), &r); err != nil {
			t.Fatal(err)
		}
		return r.Alerts
	}
	send(1, "curl http://cdn.bad.example/x")
	if got := alerts(); len(got) != 0 {
		t.Fatalf("a sender can claim a match: %+v", got)
	}
	code, b := admin.do("POST", "/api/v1/lists", `{"name":"feed","text":"# c\nbad.example\n198.51.100.0/24\n10.0.0.1\n"}`)
	if code != 200 || !strings.Contains(b, `"count":2`) || !strings.Contains(b, `"skipped":1`) {
		t.Fatalf("save: %d %s", code, b)
	}
	send(2, "curl http://cdn.bad.example/x")
	send(3, "connect 198.51.100.7:443")
	got := alerts()
	if len(got) != 2 || got[0].Entity["threat_indicator"] != "198.51.100.7" || got[1].Entity["threat_indicator"] != "bad.example" {
		t.Errorf("alerts: %+v", got)
	}
	// The first event was stored before the list existed.
	if _, b := admin.do("GET", "/api/v1/lists/matches", ""); !strings.Contains(b, `"indicator":"bad.example","list":"feed","count":2`) || !strings.Contains(b, `"scanned":3`) {
		t.Errorf("past matches: %s", b)
	}
	for _, text := range []string{"", "nothing here", "10.0.0.0/8"} {
		if code, _ := admin.do("POST", "/api/v1/lists", fmt.Sprintf(`{"name":"feed","text":%q}`, text)); code != 422 {
			t.Errorf("%q: %d", text, code)
		}
	}
	// Another process replaces the list, as "yamori threat import" does.
	if err := e.store.SaveThreatList(t.Context(), "feed", []string{"other.example"}, "cli"); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.loadLists(t.Context()); err != nil {
		t.Fatal(err)
	}
	send(4, "bad.example again")
	if n := len(alerts()); n != 2 {
		t.Errorf("a removed entry still matches: %d alerts", n)
	}
	if code, _ := admin.do("DELETE", "/api/v1/lists/1", ""); code != 200 {
		t.Errorf("delete: %d", code)
	}
	if _, b := admin.do("GET", "/api/v1/lists", ""); !strings.Contains(b, `"lists":[]`) {
		t.Errorf("after delete: %s", b)
	}
}

func TestRequiredTwoStepLogin(t *testing.T) {
	t.Parallel()
	e := setup(t)
	admin, viewer := e.as("admin"), e.as("viewer")
	if code, _ := admin.do("PATCH", "/api/v1/settings", `{"require_mfa":true}`); code != 409 {
		t.Errorf("an admin without two-step login can demand it: %d", code)
	}
	enroll := func(c *client) {
		t.Helper()
		secret := auth.NewTOTPSecret()
		body := fmt.Sprintf(`{"password":%q,"secret":%q,"code":%q}`, testPassword, secret, appCode(secret, 0))
		if code, b := c.do("POST", "/api/v1/me/mfa", body); code != 200 {
			t.Fatalf("enroll: %d %s", code, b)
		}
	}
	enroll(admin)
	if code, b := admin.do("PATCH", "/api/v1/settings", `{"require_mfa":true}`); code != 200 || !strings.Contains(b, `"require_mfa":true`) {
		t.Fatalf("%d %s", code, b)
	}
	// An open session is limited at once, but can still set up two-step login.
	for _, path := range []string{"/api/v1/events", "/api/v1/stats", "/api/v1/stream", "/api/v1/alerts"} {
		if code, b := viewer.do("GET", path, ""); code != 403 || !strings.Contains(b, `"enroll":true`) {
			t.Errorf("%s: %d %s", path, code, b)
		}
	}
	if code, b := viewer.do("GET", "/api/v1/me", ""); code != 200 || !strings.Contains(b, `"must_enroll":true`) {
		t.Errorf("me: %d %s", code, b)
	}
	if code, b := e.as("").do("POST", "/api/v1/login", `{"name":"analyst","password":"`+testPassword+`"}`); code != 200 || !strings.Contains(b, `"must_enroll":true`) {
		t.Errorf("login: %d %s", code, b)
	}
	enroll(viewer)
	if code, _ := viewer.do("GET", "/api/v1/stats", ""); code != 200 {
		t.Errorf("after enrolling: %d", code)
	}
	if code, _ := viewer.do("DELETE", "/api/v1/me/mfa", `{"password":"`+testPassword+`","code":"000000"}`); code != 409 {
		t.Errorf("two-step login can be turned off while it is required: %d", code)
	}
	// The requirement survives a restart.
	next := New(Config{}, e.store)
	defer next.Shutdown()
	if err := next.loadSettings(t.Context()); err != nil || !next.requireMFA.Load() {
		t.Errorf("not loaded: %v", err)
	}
}

func TestWebhookSettings(t *testing.T) {
	t.Parallel()
	e := setup(t)
	admin := e.as("admin")
	got := make(chan string, 10)
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- r.URL.Path + " " + string(b)
	}))
	defer hook.Close()

	if code, _ := admin.do("POST", "/api/v1/settings/webhook/test", ""); code != 409 {
		t.Errorf("test without an address: %d", code)
	}
	for _, body := range []string{`{"webhook":"http://hooks.example.com/x"}`, `{"webhook":"nonsense"}`, `{"webhook":"https://hooks.example.com/x","webhook_level":"loud"}`} {
		if code, _ := admin.do("PATCH", "/api/v1/settings", body); code != 400 {
			t.Errorf("%s: %d", body, code)
		}
	}
	code, b := admin.do("PATCH", "/api/v1/settings", `{"webhook":"`+hook.URL+`/services/T0/very-secret"}`)
	if code != 200 || strings.Contains(b, "very-secret") || !strings.Contains(b, `"webhook":"127.0.0.1`) {
		t.Errorf("save: %d %s", code, b)
	}
	if _, b := admin.do("GET", "/api/v1/audit", ""); strings.Contains(b, "very-secret") || !strings.Contains(b, "settings.change") {
		t.Errorf("audit log: %s", b)
	}
	if v, err := e.store.Setting(t.Context(), "webhook"); err != nil || v == "" || strings.Contains(v, "very-secret") {
		t.Errorf("address stored in clear text: %q %v", v, err)
	}
	if code, b := admin.do("POST", "/api/v1/settings/webhook/test", ""); code != 200 {
		t.Errorf("test: %d %s", code, b)
	}
	if m := <-got; !strings.HasPrefix(m, "/services/T0/very-secret ") || !strings.Contains(m, "test message") {
		t.Errorf("received %q", m)
	}
	// Turning it off stops delivery.
	if code, b := admin.do("PATCH", "/api/v1/settings", `{"webhook":""}`); code != 200 || !strings.Contains(b, `"webhook":""`) || e.srv.hook.Load() != nil {
		t.Errorf("remove: %d %s", code, b)
	}
	hook.Close()
	admin.do("PATCH", "/api/v1/settings", `{"webhook":"`+hook.URL+`/services/T0/very-secret"}`)
	if code, b := admin.do("POST", "/api/v1/settings/webhook/test", ""); code != 502 || strings.Contains(b, "very-secret") {
		t.Errorf("unreachable: %d %s", code, b)
	}
}
