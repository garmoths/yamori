package incident_test

import (
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"yamori/internal/detect"
	"yamori/internal/incident"
	"yamori/internal/parse"
	"yamori/internal/sigma"
	"yamori/internal/simulate"
	"yamori/internal/store"
	"yamori/rules"
)

var t0 = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func alert(id string, minute int, entity map[string]string) store.StoredAlert {
	at := t0.Add(time.Duration(minute) * time.Minute)
	return store.StoredAlert{Status: "open", Alert: detect.Alert{ID: id, Level: "low", Entity: entity, FirstSeen: at, LastSeen: at}}
}

func TestLinking(t *testing.T) {
	type e = map[string]string
	for _, c := range []struct {
		name string
		a, b e
		gap  int
		want int
	}{
		{"same address", e{"src_ip": "1"}, e{"src_ip": "1", "user": "x"}, 5, 1},
		{"different address", e{"src_ip": "1"}, e{"src_ip": "2"}, 5, 2},
		{"same account on a host", e{"user": "x", "host": "h"}, e{"user": "x", "host": "h"}, 5, 1},
		{"same user name elsewhere", e{"user": "root", "host": "h"}, e{"user": "root", "host": "i"}, 5, 2},
		{"different users on one host", e{"user": "x", "host": "h"}, e{"user": "y", "host": "h"}, 5, 2},
		{"host only joins", e{"user": "x", "host": "h"}, e{"host": "h"}, 5, 1},
		{"too far apart", e{"src_ip": "1"}, e{"src_ip": "1"}, 90, 2},
	} {
		if got := incident.Group([]store.StoredAlert{alert("a", 0, c.a), alert("b", c.gap, c.b)}); len(got) != c.want {
			t.Errorf("%s: %d incidents, want %d", c.name, len(got), c.want)
		}
	}
	if got := incident.Group(nil); got == nil || len(got) != 0 {
		t.Error("no alerts must give an empty list")
	}
}

// The simulated intrusion has four strands with nothing in common in the logs: a web scan,
// an SSH break-in, an infected workstation and a scan of the inner network. The last one was
// started from web-1, but the firewall only knows an address. Each should read as one story.
func TestSimulatedIntrusion(t *testing.T) {
	e, err := sigma.LoadFS(rules.Files)
	if err != nil {
		t.Fatal(err)
	}
	d := detect.New(e)
	latest := map[string]store.StoredAlert{}
	for _, l := range simulate.Attack(rand.New(rand.NewPCG(3, 3)), t0) {
		ev, err := parse.Line(l.Format, l.Text, t0)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range d.Process(ev) {
			latest[a.ID] = store.StoredAlert{Alert: a, Status: "open"}
		}
	}
	var all []store.StoredAlert
	for _, a := range latest {
		all = append(all, a)
	}
	got := incident.Group(all)
	if len(got) != 4 {
		for _, in := range got {
			t.Logf("%v %v %v: %d alerts", in.Addresses, in.Accounts, in.Hosts, len(in.Alerts))
		}
		t.Fatalf("%d incidents, want 4", len(got))
	}
	i := slices.IndexFunc(got, func(in incident.Incident) bool { return slices.Contains(in.Accounts, "backup") })
	if i < 0 {
		t.Fatal("no incident for the stolen account")
	}
	in := got[i]
	if in.Level != "critical" || !slices.Contains(in.Hosts, "web-1") || !slices.Contains(in.Hosts, "db-1") || !slices.Contains(in.Hosts, "fw-1") || len(in.Addresses) != 1 {
		t.Errorf("incomplete story: %s %v %v", in.Level, in.Hosts, in.Addresses)
	}
	for _, s := range []string{"credential_access", "initial_access", "privilege_escalation", "persistence", "defense_evasion"} {
		if !slices.Contains(in.Stages, s) {
			t.Errorf("stage %s is missing from %v", s, in.Stages)
		}
	}
}
