package ruleset

import (
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"yamori/internal/detect"
	"yamori/internal/event"
	"yamori/internal/store"
)

const (
	base  = "title: Failure\nid: fail\nname: fail\nlevel: low\ndetection: {s: {outcome: failure}, condition: s}\n---\ntitle: Brute force\nid: brute\nlevel: high\ncorrelation: {type: event_count, rules: [fail], group-by: [src_ip], timespan: 5m, condition: {gte: 3}}\n"
	extra = "title: Root\nid: root\nlevel: low\ndetection: {s: {user: root}, condition: s}\n"
)

type pipe struct{ d *detect.Detector }

func (p *pipe) Detector() *detect.Detector     { return p.d }
func (p *pipe) SetDetector(d *detect.Detector) { p.d = d }

func fail(p *pipe, sec int) (titles string) {
	at := time.Date(2026, 1, 1, 0, 0, sec, 0, time.UTC)
	for _, a := range p.d.Process(&event.Event{ID: event.NewID(), Time: at, Fields: map[string]any{"outcome": "failure", "src_ip": "1.1.1.1", "user": "x"}}) {
		titles += a.Title
	}
	return titles
}

// Editing rules in the middle of an attack must not reset what other rules have counted.
func TestChangesKeepCorrelationState(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	files := fstest.MapFS{"a.yml": {Data: []byte(base)}}
	m, e, err := Load(t.Context(), files, st)
	if err != nil {
		t.Fatal(err)
	}
	p := &pipe{detect.New(e)}
	m.Use(p)
	fail(p, 1)
	if _, err := m.Save(t.Context(), extra, "", "a"); err != nil {
		t.Fatal(err)
	}
	fail(p, 2)
	if err := m.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := fail(p, 3); got != "Brute force" {
		t.Errorf("alerts = %q", got)
	}
	// Switching the building block off silences the correlation, switching it on starts over.
	for _, on := range []bool{false, true} {
		if err := m.SetEnabled(t.Context(), "fail", on, "a"); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		id string
		on bool
	}{{"brute", false}} {
		if err := m.SetEnabled(t.Context(), c.id, c.on, "a"); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 5 {
		if got := fail(p, 1000+i); got != "" {
			t.Errorf("disabled correlation fired: %q", got)
		}
	}
	// After a restart everything is as it was.
	_, e, err = Load(t.Context(), files, st)
	if err != nil || !e.Disabled("brute") || len(e.Rules) != 2 {
		t.Errorf("after restart: %v", err)
	}
	// An update may ship a rule with the ID of a custom one. The server must still start.
	files["b.yml"] = &fstest.MapFile{Data: []byte(strings.Replace(extra, "Root", "Shipped", 1))}
	m, e, err = Load(t.Context(), files, st)
	if err != nil || len(e.Rules) != 2 || m.Problems()["root"] == "" {
		t.Errorf("conflict: %v %v", err, m.Problems())
	}
}
