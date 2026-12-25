package risk

import (
	"testing"
	"time"

	"yamori/internal/detect"
	"yamori/internal/store"
)

var now = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func alert(rule, level, status string, age time.Duration, entity map[string]string) store.StoredAlert {
	at := now.Add(-age)
	return store.StoredAlert{Status: status, Alert: detect.Alert{RuleID: rule, Title: rule, Level: level, Entity: entity, FirstSeen: at, LastSeen: at}}
}

func TestRank(t *testing.T) {
	type e = map[string]string
	var as []store.StoredAlert
	for range 100 { // one noisy low rule
		as = append(as, alert("noise", "low", "open", 0, e{"host": "noisy"}))
	}
	as = append(as,
		alert("a", "critical", "open", 0, e{"host": "hit", "user": "root"}), alert("b", "high", "investigating", 0, e{"host": "HIT", "src_ip": "192.0.2.1"}),
		alert("a", "critical", "open", 30*24*time.Hour, e{"host": "old"}),
		alert("a", "critical", "resolved", 0, e{"host": "done"}))
	got := Rank(Host, as, now)
	order := []string{}
	score := map[string]int{}
	for _, x := range got {
		order = append(order, x.Name)
		score[x.Name] = x.Score
	}
	if len(got) != 4 || order[0] != "hit" || order[1] != "noisy" {
		t.Fatalf("order = %v %v", order, score)
	}
	if got[0].Alerts != 2 || len(got[0].Reasons) != 2 || got[0].Reasons[0].RuleID != "a" || score["hit"] < 55 || score["hit"] > 70 {
		t.Errorf("hit = %+v", got[0])
	}
	if score["noisy"] > 5 || score["old"] > 1 || score["done"] != 0 {
		t.Errorf("scores = %v", score)
	}
	if a := Rank(Account, as, now); len(a) != 1 || a[0].Name != "root@hit" {
		t.Errorf("accounts = %+v", a)
	}
	if a := Rank(Address, as, now); len(a) != 1 || a[0].Name != "192.0.2.1" {
		t.Errorf("addresses = %+v", a)
	}
}
