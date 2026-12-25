package api

import (
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"

	"yamori/internal/detect"
	"yamori/internal/pipeline"
	"yamori/internal/ruleset"
	"yamori/internal/store"
)

func TestFirstSetup(t *testing.T) {
	t.Parallel()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, rules, err := ruleset.Load(t.Context(), fstest.MapFS{}, st)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(Config{SetupCode: "ABCD-EFGH-IJKL"}, st)
	p := pipeline.New(detect.New(rules), st, 100, srv.Notify)
	if err := srv.Attach(p, m); err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv)
	t.Cleanup(func() { srv.Shutdown(); hs.Close(); p.Close(); st.Close() })
	e := &env{t, srv, hs, st, p}
	c := e.as("")

	if _, b := c.do("GET", "/api/v1/setup", ""); !strings.Contains(b, "true") {
		t.Errorf("setup not offered: %s", b)
	}
	with := func(code, name string) string {
		return `{"code":"` + code + `","name":"` + name + `","password":"` + testPassword + `"}`
	}
	for body, want := range map[string]int{with("", "a"): 403, with("ABCD-EFGH-IJKM", "a"): 403, with("ABCD-EFGH-IJKL", "a b"): 400,
		`{"code":"ABCD-EFGH-IJKL","name":"a","password":"short"}`: 400} {
		if code, b := c.do("POST", "/api/v1/setup", body); code != want {
			t.Errorf("%s: %d %s", body, code, b)
		}
	}
	// Only one of several simultaneous attempts wins.
	var created atomic.Int32
	var wg sync.WaitGroup
	for _, name := range []string{"one", "two", "three"} {
		wg.Go(func() {
			if code, _ := c.do("POST", "/api/v1/setup", with("abcd-efgh-ijkl ", name)); code == 201 {
				created.Add(1)
			}
		})
	}
	wg.Wait()
	us, _ := st.Users(t.Context())
	if created.Load() != 1 || len(us) != 1 || us[0].Role != "admin" {
		t.Errorf("%d created, users %+v", created.Load(), us)
	}
	if _, b := c.do("GET", "/api/v1/setup", ""); !strings.Contains(b, "false") {
		t.Errorf("setup still offered: %s", b)
	}
	if code, _ := c.do("POST", "/api/v1/setup", with("ABCD-EFGH-IJKL", "late")); code != 409 {
		t.Errorf("second setup: %d", code)
	}
}

func TestMetrics(t *testing.T) {
	t.Parallel()
	e := setup(t)
	e.attack("root")
	w := httptest.NewRecorder()
	e.srv.Metrics().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if b := w.Body.String(); !strings.Contains(b, "\nyamori_events_stored_total 1\n") || !strings.Contains(b, "\nyamori_rules 1\n") {
		t.Errorf("metrics:\n%s", b)
	}
	if code, b := e.as("admin").do("GET", "/metrics", ""); code == 200 {
		t.Errorf("metrics are on the main listener: %s", b)
	}
}
