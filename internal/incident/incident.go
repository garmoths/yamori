// Package incident joins alerts that belong to the same intrusion into one story.
package incident

import (
	"slices"
	"strings"
	"time"

	"yamori/internal/sigma"
	"yamori/internal/store"
)

// maxGap is the longest silence between two alerts of one incident.
const maxGap = time.Hour

// Stages lists ATT&CK tactics in the order an intrusion usually passes through them.
var Stages = []string{"reconnaissance", "initial_access", "execution", "persistence", "privilege_escalation",
	"defense_evasion", "credential_access", "discovery", "lateral_movement", "collection", "command_and_control", "exfiltration", "impact"}

// Incident is a set of linked alerts, oldest first.
type Incident struct {
	ID        string              `json:"id"` // the first alert's ID
	Level     string              `json:"level"`
	Open      int                 `json:"open"`
	FirstSeen time.Time           `json:"first_seen"`
	LastSeen  time.Time           `json:"last_seen"`
	Stages    []string            `json:"stages"`
	Addresses []string            `json:"addresses"`
	Accounts  []string            `json:"accounts"`
	Hosts     []string            `json:"hosts"`
	Alerts    []store.StoredAlert `json:"alerts"`
}

// Group links alerts that share a source address or an account on a host. An alert that
// names only a host joins whatever else happens there at the time. Sharing just a user name
// or just a host is otherwise not enough: "root" and busy servers would join everything.
func Group(alerts []store.StoredAlert) []Incident {
	alerts = slices.Clone(alerts)
	slices.SortStableFunc(alerts, func(a, b store.StoredAlert) int { return a.FirstSeen.Compare(b.FirstSeen) })
	parent := make([]int, len(alerts))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		if parent[i] != i {
			parent[i] = find(parent[i])
		}
		return parent[i]
	}
	join := func(a, b int) { // the older alert stays the root, which keeps IDs stable
		if a, b = find(a), find(b); a != b {
			parent[max(a, b)] = min(a, b)
		}
	}
	type seen struct {
		index int
		until time.Time
	}
	last := map[string]seen{}
	link := func(i int, key string, record bool) {
		a := alerts[i]
		p, ok := last[key]
		if ok && a.FirstSeen.Sub(p.until) <= maxGap {
			join(p.index, i)
		}
		if record && (!ok || a.LastSeen.After(p.until)) {
			last[key] = seen{i, a.LastSeen}
		}
	}
	for i, a := range alerts {
		ip, user, host := a.Entity["src_ip"], a.Entity["user"], hostOf(a)
		if ip != "" {
			link(i, "ip\x00"+ip, true)
		}
		if user != "" && host != "" {
			link(i, "account\x00"+user+"\x00"+host, true)
		}
		if host != "" {
			lonely := ip == "" && user == ""
			if lonely {
				link(i, "host\x00"+host, false)
			}
			last["host\x00"+host] = seen{i, a.LastSeen}
		}
	}

	byRoot := map[int]*Incident{}
	var order []int
	for i, a := range alerts {
		r := find(i)
		in := byRoot[r]
		if in == nil {
			in = &Incident{ID: alerts[r].ID, Level: a.Level, FirstSeen: a.FirstSeen, LastSeen: a.LastSeen,
				Stages: []string{}, Addresses: []string{}, Accounts: []string{}, Hosts: []string{}}
			byRoot[r] = in
			order = append(order, r)
		}
		in.add(a)
	}
	out := make([]Incident, 0, len(order))
	for _, r := range order {
		in := byRoot[r]
		slices.SortFunc(in.Stages, func(a, b string) int { return slices.Index(Stages, a) - slices.Index(Stages, b) })
		out = append(out, *in)
	}
	slices.SortStableFunc(out, func(a, b Incident) int { return b.LastSeen.Compare(a.LastSeen) })
	return out
}

func hostOf(a store.StoredAlert) string {
	if h := a.Entity["host"]; h != "" {
		return h
	}
	return a.Host
}

func (in *Incident) add(a store.StoredAlert) {
	in.Alerts = append(in.Alerts, a)
	if slices.Index(sigma.Levels, a.Level) > slices.Index(sigma.Levels, in.Level) {
		in.Level = a.Level
	}
	if a.Status == "open" || a.Status == "investigating" {
		in.Open++
	}
	if a.LastSeen.After(in.LastSeen) {
		in.LastSeen = a.LastSeen
	}
	put := func(list *[]string, v string) {
		if v != "" && !slices.Contains(*list, v) {
			*list = append(*list, v)
		}
	}
	put(&in.Addresses, a.Entity["src_ip"])
	put(&in.Accounts, a.Entity["user"])
	put(&in.Hosts, hostOf(a))
	for _, t := range a.Tags {
		if s, ok := strings.CutPrefix(t, "attack."); ok && slices.Contains(Stages, s) {
			put(&in.Stages, s)
		}
	}
}
