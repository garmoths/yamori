package store

import (
	"testing"
	"time"

	"yamori/internal/event"
	"yamori/internal/query"
)

// A search over too many events shows what was counted in time.
func TestSummaryWithinBudget(t *testing.T) {
	t.Parallel()
	s := open(t)
	now := time.Now().UTC().Truncate(time.Second)
	var evs []*event.Event
	for i := range 120 {
		evs = append(evs, &event.Event{Time: now.Add(-time.Duration(i) * time.Minute), Host: "h", Message: "x"})
	}
	for i := range evs {
		evs[i].ID = evs[i].Time.String()
	}
	if err := s.Save(ctx, evs, nil, nil); err != nil {
		t.Fatal(err)
	}
	from, to := now.Add(-2*time.Hour), now.Add(time.Second)
	all, err := s.Summarize(ctx, query.Filter{SQL: "1"}, from, to, 60, time.Minute)
	if err != nil || all.Total != 120 || all.Sampled != 120 || all.Since != nil || all.Facets[0].Values[0].Count != 120 {
		t.Errorf("%+v %v", all, err)
	}
	part, err := s.Summarize(ctx, query.Filter{SQL: "1"}, from, to, 60, time.Nanosecond)
	if err != nil || part.Since == nil || part.Total != 0 {
		t.Errorf("%+v %v", part, err)
	}
}

func TestSearchByNetwork(t *testing.T) {
	t.Parallel()
	s := open(t)
	var evs []*event.Event
	for i, ip := range []any{"10.0.1.5", "10.1.0.1", "::ffff:10.0.1.6", "2001:db8::1", "not an address", []any{"192.0.2.1", "10.0.1.7"}, int64(10), "10.0.1.0/24"} {
		evs = append(evs, &event.Event{ID: string(rune('a' + i)), Time: time.Now(), Host: "10.0.1.9", Message: "x", Fields: map[string]any{"src_ip": ip, "answers": ip}})
	}
	if err := s.Save(ctx, evs, nil, nil); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]int{"src_ip:10.0.1.0/24": 3, "src_ip:10.0.1.77/24": 2, "answers:10.0.1.0/24": 4, "-answers:10.0.0.0/8": 4, "src_ip:2001:db8::/32": 1, "-src_ip:10.0.0.0/8": 5, "host:10.0.1.0/24": 8, `src_ip:"10.0.1.0/24"`: 1, "src_ip:10.0.1.0/99": 0, "src_ip:10.0.1.*": 2, "answers:10.0.1.*": 3} {
		f, err := query.Compile(q)
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := s.Events(ctx, Search{Filter: f, From: time.Now().Add(-time.Hour), To: time.Now().Add(time.Hour), Limit: 50})
		if err != nil || len(got) != want {
			t.Errorf("%s: %d events, want %d, %v", q, len(got), want, err)
		}
	}
}
