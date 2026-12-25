// Package detect runs events through the rule engine and stateful correlations.
package detect

import (
	"container/list"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"yamori/internal/event"
	"yamori/internal/sigma"
)

const (
	// maxGroups bounds memory per correlation: an attacker who can vary the grouping
	// field (for example with spoofed addresses) evicts old groups instead of growing the heap.
	maxGroups = 50_000
	// dedupWindow folds repeats of one rule on the same entity into a single alert.
	dedupWindow = 10 * time.Minute
	maxEvidence = 50
	// maxFold ends an alert that is repeated again and again, so that a new day brings a new one.
	maxFold = 24 * time.Hour
)

// Alert is a detection result. Re-emitting an alert with the same ID updates it.
type Alert struct {
	ID        string            `json:"id"`
	RuleID    string            `json:"rule_id"`
	Title     string            `json:"title"`
	Level     string            `json:"level"`
	Kind      string            `json:"kind"` // "rule" or "correlation"
	Tags      []string          `json:"tags"`
	Host      string            `json:"host,omitempty"`
	Entity    map[string]string `json:"entity"`
	FirstSeen time.Time         `json:"first_seen"`
	LastSeen  time.Time         `json:"last_seen"`
	Count     int               `json:"count"`
	EventIDs  []string          `json:"event_ids"`
}

// Detector is safe for concurrent use.
type Detector struct {
	engine  *sigma.Engine
	cors    []*tracker
	recent  *recent
	evicted *atomic.Int64
}

// recent folds repeated matches of a rule into one alert.
type recent struct {
	mu     sync.Mutex
	alerts *lru[*Alert]
}

// New builds a detector with empty correlation state.
func New(e *sigma.Engine) *Detector { return Replace(nil, e) }

// Replace builds a detector for a changed rule set. Correlations that did not change keep
// what they have counted so far, so editing one rule does not make others forget an attack
// in progress.
func Replace(old *Detector, e *sigma.Engine) *Detector {
	d := &Detector{engine: e, evicted: new(atomic.Int64)}
	kept := map[string]*tracker{}
	if old != nil {
		d.evicted, d.recent = old.evicted, old.recent
		for _, t := range old.cors {
			kept[t.rule.ID] = t
		}
	} else {
		d.recent = &recent{alerts: newLRU[*Alert](maxGroups, d.evicted)}
	}
	for _, c := range e.Correlations {
		if e.Disabled(c.ID) {
			continue
		}
		t := kept[c.ID]
		if t == nil || t.rule.Text == "" || t.rule.Text != c.Text || !slices.Equal(t.rule.RuleIDs, c.RuleIDs) {
			t = &tracker{rule: c, groups: newLRU[*window](maxGroups, d.evicted)}
		}
		d.cors = append(d.cors, t)
	}
	return d
}

// Engine returns the rule set in use.
func (d *Detector) Engine() *sigma.Engine { return d.engine }

// Evicted counts state entries dropped because a table was full.
func (d *Detector) Evicted() int64 { return d.evicted.Load() }

// Process evaluates one event and returns new or updated alerts.
func (d *Detector) Process(ev *event.Event) []Alert {
	rules := d.engine.Match(ev)
	if len(rules) == 0 {
		return nil // correlations only consume rule matches
	}
	var out []Alert
	matched := make(map[string]bool, len(rules)+1)
	for _, r := range rules {
		matched[r.ID] = true
		if !d.engine.Silent(r.ID) {
			out = append(out, d.single(r, ev))
		}
	}
	for _, t := range d.cors {
		a, changed, fired := t.observe(ev, matched)
		if fired {
			matched[t.rule.ID] = true // lets correlations build on each other
		}
		if !changed {
			continue
		}
		if !d.engine.Silent(t.rule.ID) {
			out = append(out, a)
		}
	}
	return out
}

func (d *Detector) single(r *sigma.Rule, ev *event.Event) Alert {
	entity := map[string]string{}
	for _, k := range []string{"src_ip", "user", "host"} {
		if v, ok := sigma.Field(ev, k); ok && sigma.Text(v) != "" {
			entity[k] = sigma.Text(v)
		}
	}
	if v, ok := ev.Fields["threat_indicator"].(string); ok {
		entity["threat_indicator"] = v
	}
	key := groupKey(r.ID, entity["src_ip"], entity["user"], entity["host"], entity["threat_indicator"])
	d.recent.mu.Lock()
	defer d.recent.mu.Unlock()
	if a, ok := d.recent.alerts.get(key); ok && ev.Time.Sub(a.LastSeen).Abs() < dedupWindow && ev.Time.Sub(a.FirstSeen) < maxFold {
		a.extend(ev)
		return a.clone()
	}
	a := &Alert{ID: event.NewID(), RuleID: r.ID, Title: r.Title, Level: r.Level, Kind: "rule", Tags: r.Tags,
		Host: ev.Host, Entity: entity, FirstSeen: ev.Time, LastSeen: ev.Time, Count: times(ev), EventIDs: []string{ev.ID}}
	d.recent.alerts.put(key, a)
	return a.clone()
}

// times is how often the message of an event was written, since syslog can fold repeats into one.
func times(ev *event.Event) int {
	n, _ := ev.Fields["repeated"].(int64)
	return int(min(max(n, 1), 1_000_000))
}

// Site shortens an IPv6 address to its /64 network for counting. One customer usually has at
// least that many addresses and can use another one for every attempt.
func Site(s string) string {
	if strings.Count(s, ":") < 2 {
		return s
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Unmap().Is4() {
		return s
	}
	p, _ := ip.WithZone("").Prefix(64)
	return p.String()
}

// extend adds one more event to an alert.
func (a *Alert) extend(ev *event.Event) {
	a.Count += times(ev)
	if ev.Time.After(a.LastSeen) {
		a.LastSeen = ev.Time
	}
	if ev.Time.Before(a.FirstSeen) {
		a.FirstSeen = ev.Time
	}
	if len(a.EventIDs) < maxEvidence {
		a.EventIDs = append(a.EventIDs, ev.ID)
	}
}

// Forget makes the next match of the given alerts raise a new one. It is called when alerts are
// closed: what happens afterwards must not disappear in an alert that nobody looks at any more.
func (d *Detector) Forget(ids []string) {
	closed := make(map[string]bool, len(ids))
	for _, id := range ids {
		closed[id] = true
	}
	d.keep(func(_ string, a *Alert) *Alert {
		if closed[a.ID] {
			return nil
		}
		return a
	})
}

// keep replaces every alert that may still grow with what f returns, or drops it for nil.
func (d *Detector) keep(f func(kind string, a *Alert) *Alert) {
	d.recent.mu.Lock()
	for k, e := range d.recent.alerts.items {
		it := e.Value.(*lruItem[*Alert])
		if it.val = f("rule", it.val); it.val == nil {
			d.recent.alerts.order.Remove(e)
			delete(d.recent.alerts.items, k)
		}
	}
	d.recent.mu.Unlock()
	for _, t := range d.cors {
		t.mu.Lock()
		for _, e := range t.groups.items {
			for w := e.Value.(*lruItem[*window]).val; w != nil; w = w.late {
				if w.alert == nil {
					continue
				}
				if w.alert = f("correlation", w.alert); w.alert == nil {
					w.quietUntil = time.Time{}
				}
			}
		}
		t.mu.Unlock()
	}
}

// Warm counts events that were stored before a restart, oldest first, so that an attack in
// progress is not forgotten. It raises nothing. The open alerts from that time go on growing;
// what was closed or never stored starts anew.
func (d *Detector) Warm(evs []*event.Event, open []Alert) {
	for _, ev := range evs {
		d.Process(ev)
	}
	known := map[string]*Alert{}
	for _, a := range open {
		a := a.clone()
		key := groupKey(append([]string{a.RuleID}, pairs(a.Entity)...)...)
		if k := known[key]; k == nil || a.LastSeen.After(k.LastSeen) {
			known[key] = &a
		}
	}
	d.keep(func(_ string, a *Alert) *Alert {
		return known[groupKey(append([]string{a.RuleID}, pairs(a.Entity)...)...)]
	})
}

func pairs(m map[string]string) []string {
	var out []string
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, k, m[k])
	}
	return out
}

func (a *Alert) clone() Alert {
	c := *a
	c.EventIDs = slices.Clone(a.EventIDs)
	return c
}

// hit is one contribution to a window. value is what must be distinct, if anything.
type hit struct {
	at    time.Time
	id    string
	value string
}

type window struct {
	newest     time.Time // latest event seen
	late       *window   // for events from before the time this window covers
	hits       []hit     // sorted by time, never longer than the rule threshold
	chain      [][]hit   // temporal_ordered: best partial sequence ending at each step
	quietUntil time.Time
	alert      *Alert // the last one raised, which grows while the attack goes on
}

type tracker struct {
	mu     sync.Mutex
	rule   *sigma.Correlation
	groups *lru[*window]
}

// observe returns an alert if one was raised or has grown. fired says that the condition was met
// again, which is what other correlations count.
func (t *tracker) observe(ev *event.Event, matched map[string]bool) (a Alert, changed, fired bool) {
	c := t.rule
	var steps []int
	for i, id := range c.RuleIDs {
		if matched[id] {
			steps = append(steps, i)
		}
	}
	if len(steps) == 0 {
		return Alert{}, false, false
	}
	entity := make(map[string]string, len(c.GroupBy))
	parts := make([]string, len(c.GroupBy))
	for i, f := range c.GroupBy {
		v, ok := sigma.Field(ev, f)
		if !ok || v == nil {
			return Alert{}, false, false // events without the key do not belong to any group
		}
		entity[f] = sigma.Text(v)
		parts[i] = Site(entity[f])
	}
	var value string
	if c.Type == sigma.ValueCount {
		v, ok := sigma.Field(ev, c.Field)
		if !ok || v == nil {
			return Alert{}, false, false
		}
		value = Site(sigma.Text(v))
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	key := groupKey(parts...)
	w, ok := t.groups.get(key)
	if !ok {
		w = &window{chain: make([][]hit, len(c.RuleIDs))}
		t.groups.put(key, w)
	}
	w = w.lane(ev.Time, c.Timespan)
	// After firing, stay quiet for one timespan so an ongoing attack is one alert, not thousands.
	// Only the number of attempts goes on.
	if ev.Time.Before(w.quietUntil) {
		if w.alert != nil && c.Type == sigma.EventCount {
			w.alert.extend(ev)
			return w.alert.clone(), true, false
		}
		return Alert{}, false, false
	}

	var evidence []hit
	switch c.Type {
	case sigma.EventCount:
		for range min(times(ev), c.Threshold) {
			w.add(hit{at: ev.Time, id: ev.ID}, false, c.Timespan, c.Threshold)
		}
		evidence = w.hits
	case sigma.ValueCount:
		w.add(hit{ev.Time, ev.ID, value}, true, c.Timespan, c.Threshold)
		evidence = w.hits
	case sigma.Temporal:
		for _, s := range steps {
			w.add(hit{ev.Time, ev.ID, c.RuleIDs[s]}, true, c.Timespan, c.Threshold)
		}
		evidence = w.hits
	case sigma.TemporalOrdered:
		evidence = w.advance(ev, steps, c.Timespan)
	}
	if len(evidence) < c.Threshold {
		return Alert{}, false, false
	}
	a = Alert{ID: event.NewID(), RuleID: c.ID, Title: c.Title, Level: c.Level, Kind: "correlation", Tags: c.Tags,
		Host: ev.Host, Entity: entity, FirstSeen: evidence[0].at, LastSeen: evidence[len(evidence)-1].at, Count: len(evidence)}
	if c.Type == sigma.Temporal || c.Type == sigma.TemporalOrdered {
		// The event that completes a sequence names the account and host that matter, for
		// example who logged in after a brute force. That links the alert to what follows.
		for _, k := range []string{"user", "host"} {
			if v, ok := sigma.Field(ev, k); ok && entity[k] == "" && sigma.Text(v) != "" {
				entity[k] = sigma.Text(v)
			}
		}
	}
	for _, h := range evidence[max(0, len(evidence)-maxEvidence):] {
		if !slices.Contains(a.EventIDs, h.id) {
			a.EventIDs = append(a.EventIDs, h.id)
		}
	}
	w.hits, w.chain = nil, make([][]hit, len(c.RuleIDs))
	w.quietUntil = ev.Time.Add(c.Timespan)
	if last := w.alert; last != nil && c.Type != sigma.TemporalOrdered && a.FirstSeen.Sub(last.LastSeen) <= c.Timespan && a.LastSeen.Sub(last.FirstSeen) < maxFold {
		// The same attack, still going on. It counts as a new match for other correlations.
		last.Count += a.Count
		last.LastSeen = a.LastSeen
		last.EventIDs = append(last.EventIDs, a.EventIDs[:min(len(a.EventIDs), maxEvidence-min(maxEvidence, len(last.EventIDs)))]...)
		return last.clone(), true, true
	}
	kept := a.clone()
	w.alert = &kept
	return a, true, true
}

// lane picks the window for an event of the given time. Events that are too old for the
// current window get one of their own. Otherwise a single event with a date in the future
// would hide everything that a machine reports afterwards.
func (w *window) lane(at time.Time, span time.Duration) *window {
	if w.newest.IsZero() || !at.Before(w.newest.Add(-span)) {
		if at.After(w.newest) {
			w.newest = at
		}
		return w
	}
	if w.late == nil || at.Before(w.late.newest.Add(-span)) {
		w.late = &window{newest: at, chain: make([][]hit, len(w.chain))}
	}
	if at.After(w.late.newest) {
		w.late.newest = at
	}
	return w.late
}

// add inserts h in time order, then keeps only the newest entries inside the timespan.
func (w *window) add(h hit, distinct bool, span time.Duration, limit int) {
	if distinct {
		if i := slices.IndexFunc(w.hits, func(x hit) bool { return x.value == h.value }); i >= 0 {
			if !h.at.After(w.hits[i].at) {
				return
			}
			w.hits = slices.Delete(w.hits, i, i+1)
		}
	}
	i := len(w.hits)
	for i > 0 && w.hits[i-1].at.After(h.at) {
		i--
	}
	w.hits = slices.Insert(w.hits, i, h)
	oldest := w.hits[len(w.hits)-1].at.Add(-span)
	drop := max(0, len(w.hits)-limit)
	for drop < len(w.hits) && w.hits[drop].at.Before(oldest) {
		drop++
	}
	w.hits = slices.Delete(w.hits, 0, drop)
}

// advance extends partial sequences. chain[i] holds the sequence for steps 0..i with the
// latest possible start, which is the only one worth keeping: any other expires sooner.
// Steps run from last to first so that one event cannot fill two consecutive steps.
func (w *window) advance(ev *event.Event, steps []int, span time.Duration) []hit {
	h := hit{at: ev.Time, id: ev.ID}
	for _, s := range slices.Backward(steps) {
		if s == 0 {
			w.chain[0] = []hit{h}
			continue
		}
		prev := w.chain[s-1]
		if len(prev) == 0 || h.at.Before(prev[len(prev)-1].at) || h.at.Sub(prev[0].at) > span {
			continue
		}
		w.chain[s] = append(slices.Clone(prev), h)
	}
	return w.chain[len(w.chain)-1]
}

// groupKey joins values with length prefixes so that no two distinct tuples collide.
func groupKey(parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(strconv.Itoa(len(p)))
		b.WriteByte(':')
		b.WriteString(p)
	}
	return b.String()
}

// lru is a fixed-capacity map that evicts the least recently used entry.
type lru[V any] struct {
	max     int
	order   *list.List
	items   map[string]*list.Element
	evicted *atomic.Int64
}

type lruItem[V any] struct {
	key string
	val V
}

func newLRU[V any](max int, evicted *atomic.Int64) *lru[V] {
	return &lru[V]{max: max, order: list.New(), items: map[string]*list.Element{}, evicted: evicted}
}

func (l *lru[V]) get(k string) (v V, ok bool) {
	e, ok := l.items[k]
	if !ok {
		return v, false
	}
	l.order.MoveToFront(e)
	return e.Value.(*lruItem[V]).val, true
}

func (l *lru[V]) put(k string, v V) {
	if e, ok := l.items[k]; ok {
		e.Value.(*lruItem[V]).val = v
		l.order.MoveToFront(e)
		return
	}
	l.items[k] = l.order.PushFront(&lruItem[V]{k, v})
	if l.order.Len() > l.max {
		last := l.order.Back()
		l.order.Remove(last)
		delete(l.items, last.Value.(*lruItem[V]).key)
		l.evicted.Add(1)
	}
}
