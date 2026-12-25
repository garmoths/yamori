package detect

import (
	"fmt"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"yamori/internal/event"
	"yamori/internal/sigma"
)

const base = `
title: Failed login
id: fail
detection: {s: {outcome: failure}, condition: s}
---
title: Successful login
id: ok
detection: {s: {outcome: success}, condition: s}
---
`

var t0 = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func detector(t *testing.T, correlation string) *Detector {
	t.Helper()
	e, err := sigma.LoadFS(fstest.MapFS{"r.yml": {Data: []byte(base + correlation)}})
	if err != nil {
		t.Fatal(err)
	}
	return New(e)
}

func login(sec int, outcome, ip, user string) *event.Event {
	return &event.Event{ID: event.NewID(), Time: t0.Add(time.Duration(sec) * time.Second),
		Fields: map[string]any{"outcome": outcome, "src_ip": ip, "user": user}}
}

func fired(d *Detector, id string, evs ...*event.Event) (out []Alert) {
	for _, e := range evs {
		for _, a := range d.Process(e) {
			if a.RuleID == id {
				out = append(out, a)
			}
		}
	}
	return out
}

const brute = `
title: Brute force
id: brute
correlation: {type: event_count, rules: [fail], group-by: [src_ip], timespan: 1m, condition: {gte: 3}}
`

// loud raises an alert of its own, unlike a rule that feeds a correlation.
const loud = `---
title: Any failure
id: loud
detection: {s: {outcome: failure}, condition: s}
`

func TestEventCount(t *testing.T) {
	f := func(sec int, ip string) *event.Event { return login(sec, "failure", ip, "u") }
	for _, c := range []struct {
		name string
		evs  []*event.Event
		want int
	}{
		{"below threshold", []*event.Event{f(0, "a"), f(1, "a")}, 0},
		{"at threshold", []*event.Event{f(0, "a"), f(1, "a"), f(2, "a")}, 1},
		{"split across groups", []*event.Event{f(0, "a"), f(1, "b"), f(2, "a")}, 0},
		{"window edge is inclusive", []*event.Event{f(0, "a"), f(1, "a"), f(60, "a")}, 1},
		{"outside window", []*event.Event{f(0, "a"), f(1, "a"), f(61, "a")}, 0},
		{"window slides", []*event.Event{f(0, "a"), f(50, "a"), f(70, "a"), f(80, "a")}, 1},
		{"out of order arrival", []*event.Event{f(20, "a"), f(0, "a"), f(10, "a")}, 1},
		{"one event from the future hides nothing", []*event.Event{f(90000, "a"), f(0, "a"), f(1, "a"), f(2, "a")}, 1},
		{"late events after an alert", []*event.Event{f(900, "a"), f(901, "a"), f(902, "a"), f(0, "a"), f(1, "a"), f(2, "a")}, 2},
		{"late events keep their own window", []*event.Event{f(900, "a"), f(300, "a"), f(301, "a"), f(0, "a"), f(1, "a")}, 0},
		{"stale arrival does not count", []*event.Event{f(100, "a"), f(99, "a"), f(0, "a")}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := fired(detector(t, brute), "brute", c.evs...); len(got) != c.want {
				t.Errorf("fired %d times, want %d", len(got), c.want)
			}
		})
	}
}

// all returns the last state of every alert of a rule.
func all(as []Alert) map[string]Alert {
	out := map[string]Alert{}
	for _, a := range as {
		out[a.ID] = a
	}
	return out
}

func failures(from, to, step int) (out []*event.Event) {
	for i := from; i < to; i += step {
		out = append(out, login(i, "failure", "a", "u"))
	}
	return out
}

func TestOngoingAttackIsOneAlertWithTheRealCount(t *testing.T) {
	d := detector(t, brute)
	got := all(fired(d, "brute", failures(0, 600, 1)...))
	if len(got) != 1 {
		t.Fatalf("%d alerts, want 1", len(got))
	}
	for _, a := range got {
		if a.Count != 600 || !a.LastSeen.Equal(t0.Add(599*time.Second)) || len(a.EventIDs) != maxEvidence {
			t.Errorf("count %d until %v with %d events", a.Count, a.LastSeen, len(a.EventIDs))
		}
	}
	if got := all(fired(d, "brute", failures(3000, 3010, 1)...)); len(got) != 1 {
		t.Errorf("a second attack after a break: %d alerts, want a new one", len(got))
	}
}

// Closed alerts must not swallow what happens next, whether a rule or a correlation raised them.
func TestClosedAlertStartsAnew(t *testing.T) {
	d := detector(t, brute+loud)
	first := map[string]Alert{}
	for _, e := range failures(0, 10, 1) {
		for _, a := range d.Process(e) {
			first[a.ID] = a
		}
	}
	if len(first) != 2 {
		t.Fatalf("%d alerts, want 2", len(first))
	}
	for id := range first {
		d.Forget([]string{id})
	}
	next := map[string]Alert{}
	for _, e := range failures(10, 20, 1) {
		for _, a := range d.Process(e) {
			next[a.ID] = a
		}
	}
	if len(next) != 2 {
		t.Errorf("%d new alerts, want 2", len(next))
	}
	for id := range next {
		if _, old := first[id]; old {
			t.Errorf("%s grew after it was closed", next[id].Title)
		}
	}
}

func TestOneAlertCoversAtMostADay(t *testing.T) {
	got := all(fired(detector(t, brute+loud), "loud", failures(0, 48*3600, 540)...))
	if len(got) != 2 {
		t.Errorf("two days of repeats: %d alerts, want 2", len(got))
	}
}

func TestRestartInTheMiddleOfAnAttack(t *testing.T) {
	evs := failures(0, 2, 1)
	d := detector(t, brute)
	d.Warm(evs, nil)
	if got := all(fired(d, "brute", failures(2, 3, 1)...)); len(got) != 1 {
		t.Errorf("attempts before the restart were forgotten: %d alerts", len(got))
	}
	// An alert that is still open goes on growing under its own ID.
	d = detector(t, brute)
	stored := all(fired(d, "brute", failures(0, 5, 1)...))
	var open []Alert
	for _, a := range stored {
		open = append(open, a)
	}
	d = detector(t, brute)
	d.Warm(failures(0, 5, 1), open)
	for id, a := range all(fired(d, "brute", failures(5, 9, 1)...)) {
		if _, ok := stored[id]; !ok || a.Count != 9 {
			t.Errorf("alert %s with %d events after the restart, want the old one with 9", id, a.Count)
		}
	}
	// A closed one does not.
	d = detector(t, brute)
	d.Warm(failures(0, 5, 1), nil)
	for id := range all(fired(d, "brute", failures(5, 9, 1)...)) {
		if _, ok := stored[id]; ok {
			t.Error("a closed alert grew after the restart")
		}
	}
}

func TestValueCountNeedsDistinctValues(t *testing.T) {
	d := detector(t, `
title: Spray
id: spray
correlation: {type: value_count, rules: [fail], group-by: [src_ip], timespan: 1m, condition: {field: user, gte: 3}}
`)
	if got := fired(d, "spray", login(0, "failure", "a", "u1"), login(1, "failure", "a", "u1"), login(2, "failure", "a", "u2")); len(got) != 0 {
		t.Fatal("repeated value counted twice")
	}
	got := fired(d, "spray", login(3, "failure", "a", "u3"))
	if len(got) != 1 || len(got[0].EventIDs) != 3 || got[0].Entity["src_ip"] != "a" {
		t.Errorf("alert = %+v", got)
	}
}

func TestTemporalOrder(t *testing.T) {
	const tmpl = "title: Seq\nid: seq\ncorrelation: {type: %s, rules: [fail, ok], group-by: [src_ip], timespan: 1m}\n"
	fail, ok := func(s int) *event.Event { return login(s, "failure", "a", "u") }, func(s int) *event.Event { return login(s, "success", "a", "u") }
	for _, c := range []struct {
		typ  string
		evs  []*event.Event
		want int
	}{
		{"temporal", []*event.Event{ok(0), fail(1)}, 1},
		{"temporal_ordered", []*event.Event{ok(0), fail(1)}, 0},
		{"temporal_ordered", []*event.Event{ok(0), fail(1), ok(2)}, 1},
		{"temporal_ordered", []*event.Event{fail(0), fail(50), ok(100)}, 1}, // the later start is kept
		{"temporal_ordered", []*event.Event{fail(0), ok(61)}, 0},
	} {
		if got := fired(detector(t, fmt.Sprintf(tmpl, c.typ)), "seq", c.evs...); len(got) != c.want {
			t.Errorf("%s: fired %d, want %d", c.typ, len(got), c.want)
		}
	}
}

func TestChainedCorrelation(t *testing.T) {
	d := detector(t, brute+`---
title: Brute force succeeded
id: breach
level: critical
correlation: {type: temporal_ordered, rules: [brute, ok], group-by: [src_ip], timespan: 10m}
`)
	evs := []*event.Event{login(0, "failure", "a", "u"), login(1, "failure", "a", "u"), login(2, "failure", "a", "u")}
	if len(fired(d, "breach", append(evs, login(3, "success", "b", "u"))...)) != 0 {
		t.Fatal("success from another address must not complete the chain")
	}
	if got := fired(d, "breach", login(4, "success", "a", "u")); len(got) != 1 || got[0].Level != "critical" {
		t.Errorf("got %+v", got)
	}
}

func TestRepeatsFoldIntoOneAlert(t *testing.T) {
	d := detector(t, "")
	a := fired(d, "fail", login(0, "failure", "a", "u"), login(5, "failure", "a", "u"), login(6, "failure", "b", "u"))
	if a[0].ID != a[1].ID || a[1].Count != 2 || a[2].ID == a[0].ID {
		t.Errorf("unexpected folding: %+v", a)
	}
	if later := fired(d, "fail", login(3600, "failure", "a", "u")); later[0].ID == a[0].ID {
		t.Error("alert reused after the dedup window")
	}
}

func TestStateIsBounded(t *testing.T) {
	d := detector(t, brute)
	for i := range maxGroups + 100 {
		d.Process(login(0, "failure", fmt.Sprint(i), "u"))
	}
	if n := d.cors[0].groups.order.Len(); n != maxGroups {
		t.Errorf("tracking %d groups, cap is %d", n, maxGroups)
	}
	if d.Evicted() != 100 {
		t.Errorf("evicted = %d", d.Evicted())
	}
}

func TestGroupKeyHasNoCollisions(t *testing.T) {
	if groupKey("a", "b:1") == groupKey("a:b", "1") || groupKey("1:a", "") == groupKey("", "1:a") {
		t.Error("collision")
	}
}

func TestConcurrentProcess(t *testing.T) {
	d := detector(t, brute)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 500 {
				d.Process(login(i, "failure", fmt.Sprint(g), "u"))
			}
		})
	}
	wg.Wait()
}
