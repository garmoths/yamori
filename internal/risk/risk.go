// Package risk ranks machines, accounts and addresses by their unresolved alerts.
package risk

import (
	"cmp"
	"math"
	"slices"
	"strings"
	"time"

	"yamori/internal/store"
)

// Kinds of entity.
const (
	Host    = "host"
	Account = "account" // user@host, since "root" on two servers is two accounts
	Address = "address"
)

var weight = map[string]float64{"critical": 40, "high": 18, "medium": 7, "low": 2, "informational": 0}

// halfLife is how long an unresolved alert takes to lose half of its weight.
const halfLife = 72 * time.Hour

// Reason is one rule's share of a score.
type Reason struct {
	RuleID string  `json:"rule_id"`
	Title  string  `json:"title"`
	Level  string  `json:"level"`
	Points float64 `json:"points"`
	Alerts int     `json:"alerts"`
}

// Entity is a ranked machine, account or address.
type Entity struct {
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Score     int       `json:"score"` // 0 to 100
	Reasons   []Reason  `json:"reasons"`
	Alerts    int       `json:"alerts"`
	Open      int       `json:"open"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Events    int64     `json:"events,omitempty"`
}

// Of returns the entities an alert is about.
func Of(a *store.StoredAlert) map[string]string {
	out := map[string]string{}
	host := cmp.Or(a.Entity["host"], a.Host)
	if host != "" {
		out[Host] = host
	}
	if u := a.Entity["user"]; u != "" && host != "" {
		out[Account] = u + "@" + host
	}
	if ip := a.Entity["src_ip"]; ip != "" {
		out[Address] = ip
	}
	return out
}

// Rank scores every entity of one kind, highest first. A rule counts once per entity, with
// its newest unresolved alert: a noisy rule that fires a hundred times is not a hundred
// times worse. Points are added and then squeezed below 100.
func Rank(kind string, alerts []store.StoredAlert, now time.Time) []Entity {
	type acc struct {
		Entity
		rules map[string]*Reason
	}
	all := map[string]*acc{}
	for i := range alerts {
		a := &alerts[i]
		name := Of(a)[kind]
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		e := all[key]
		if e == nil {
			e = &acc{Entity{Kind: kind, Name: name, FirstSeen: a.FirstSeen, LastSeen: a.LastSeen}, map[string]*Reason{}}
			all[key] = e
		}
		e.Alerts++
		if a.FirstSeen.Before(e.FirstSeen) {
			e.FirstSeen = a.FirstSeen
		}
		if a.LastSeen.After(e.LastSeen) {
			e.LastSeen = a.LastSeen
		}
		if a.Status != "open" && a.Status != "investigating" {
			continue
		}
		e.Open++
		age := max(0, now.Sub(a.LastSeen))
		points := weight[a.Level] * math.Exp2(-float64(age)/float64(halfLife))
		r := e.rules[a.RuleID]
		if r == nil {
			r = &Reason{RuleID: a.RuleID, Title: a.Title, Level: a.Level}
			e.rules[a.RuleID] = r
		}
		r.Alerts++
		r.Points = max(r.Points, math.Round(points*10)/10)
	}
	out := make([]Entity, 0, len(all))
	for _, e := range all {
		sum := 0.0
		e.Reasons = []Reason{}
		for _, r := range e.rules {
			sum += r.Points
			e.Reasons = append(e.Reasons, *r)
		}
		slices.SortFunc(e.Reasons, func(a, b Reason) int {
			return cmp.Or(cmp.Compare(b.Points, a.Points), cmp.Compare(a.Title, b.Title))
		})
		e.Score = int(math.Round(100 * (1 - math.Exp(-sum/60))))
		out = append(out, e.Entity)
	}
	slices.SortFunc(out, func(a, b Entity) int {
		return cmp.Or(cmp.Compare(b.Score, a.Score), b.LastSeen.Compare(a.LastSeen), cmp.Compare(a.Name, b.Name))
	})
	return out
}
