package enrich

import (
	"testing"
	"time"

	"yamori/internal/event"
)

func TestLoginFromNewNetwork(t *testing.T) {
	saved := map[string]int{}
	save := func(l Login) error { saved[l.Account+" "+l.Network]++; return nil }
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	e := New()
	e.Remember(NewLogins([]Login{{"old@h", "192.0.0.0/16", start.AddDate(0, -1, 0), start}}, save))
	for i, c := range []struct {
		day              int
		user, ip, result string
		fresh            bool
	}{
		{0, "bob", "192.0.2.1", "success", false},
		{3, "bob", "198.51.100.1", "success", false}, // still learning
		{8, "bob", "203.0.113.1", "failure", false},
		{8, "Bob", "192.0.99.1", "success", false}, // same range
		{8, "bob", "203.0.113.1", "success", true},
		{8, "bob", "203.0.113.1", "success", false}, // reported once
		{9, "bob", "127.0.0.1", "success", false},
		{9, "eve", "203.0.113.1", "success", false},
		{1, "old", "203.0.113.1", "success", true}, // known before the restart
		{9, "bob", "2001:db8::1", "success", true},
		{9, "bob", "2001:db8:5::1", "success", false},
	} {
		ev := &event.Event{Time: start.AddDate(0, 0, c.day), Host: "h", Fields: map[string]any{"action": "login", "outcome": c.result, "user": c.user, "src_ip": c.ip, NewNetwork: "forged"}}
		e.Apply(ev)
		if _, got := ev.Fields[NewNetwork]; got != c.fresh {
			t.Errorf("step %d: %v", i, ev.Fields)
		}
	}
	if saved["bob@h 192.0.0.0/16"] != 2 || saved["bob@h 203.0.0.0/16"] != 1 {
		t.Errorf("%v", saved)
	}
}
