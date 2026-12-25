// Package live detects attacks in the logs of this machine without a server or a database.
package live

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"yamori/internal/console"
	"yamori/internal/detect"
	"yamori/internal/event"
	"yamori/internal/parse"
	"yamori/internal/sigma"
	"yamori/internal/store"
)

const (
	maxEvents = 20_000 // kept in memory as evidence
	maxAlerts = 5_000
)

// Monitor keeps recent alerts in memory. It is safe for concurrent use.
type Monitor struct {
	Host    string             // names this machine when a line does not
	Since   time.Time          // older lines are ignored
	OnAlert func(detect.Alert) // called for new and for updated alerts

	engine  *sigma.Engine
	det     *detect.Detector
	mu      sync.Mutex
	alerts  map[string]*store.StoredAlert
	events  map[string]*event.Event
	order   []string // event IDs, a ring
	next    int
	lines   int
	unread  int
	changed chan struct{}
}

func New(e *sigma.Engine) *Monitor {
	return &Monitor{engine: e, det: detect.New(e), alerts: map[string]*store.StoredAlert{}, events: map[string]*event.Event{},
		order: make([]string, maxEvents), changed: make(chan struct{}, 1)}
}

// Add checks a batch of whole lines.
func (m *Monitor) Add(format string, batch []byte) {
	now := time.Now()
	for line := range bytes.Lines(batch) {
		ev, err := parse.Line(format, string(line), now)
		if errors.Is(err, parse.ErrEmpty) {
			continue
		}
		if err == nil && ev.Time.Before(m.Since) {
			continue
		}
		m.mu.Lock()
		m.lines++
		if err != nil {
			m.unread++
			m.mu.Unlock()
			continue
		}
		ev.Host = cmp.Or(ev.Host, m.Host)
		delete(m.events, m.order[m.next])
		m.events[ev.ID], m.order[m.next] = ev, ev.ID
		m.next = (m.next + 1) % maxEvents
		m.mu.Unlock()
		for _, a := range m.det.Process(ev) {
			m.put(a)
			if m.OnAlert != nil {
				m.OnAlert(a)
			}
		}
	}
}

func (m *Monitor) put(a detect.Alert) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if old := m.alerts[a.ID]; old != nil {
		old.Alert = a
	} else {
		if len(m.alerts) >= maxAlerts {
			oldest := ""
			for id, x := range m.alerts {
				if oldest == "" || x.LastSeen.Before(m.alerts[oldest].LastSeen) {
					oldest = id
				}
			}
			delete(m.alerts, oldest)
		}
		m.alerts[a.ID] = &store.StoredAlert{Alert: a, Status: "open"}
	}
	select {
	case m.changed <- struct{}{}:
	default:
	}
}

// Lines returns how many lines were checked and how many of them could not be read.
func (m *Monitor) Lines() (all, unread int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lines, m.unread
}

// The rest makes a Monitor the console.Board behind "yamori top".

func (m *Monitor) Name() string             { return m.Host }
func (m *Monitor) Changed() <-chan struct{} { return m.changed }
func (m *Monitor) Online() bool             { return true }

func (m *Monitor) Alerts(context.Context) ([]store.StoredAlert, map[string]int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.StoredAlert{}
	for _, a := range m.alerts {
		if a.Status == "open" || a.Status == "investigating" {
			out = append(out, *a)
		}
	}
	slices.SortFunc(out, func(a, b store.StoredAlert) int {
		return cmp.Or(b.LastSeen.Compare(a.LastSeen), cmp.Compare(a.ID, b.ID))
	})
	return out, nil, nil
}

func (m *Monitor) Detail(_ context.Context, id string) (d console.Detail, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.alerts[id]
	if a == nil {
		return d, store.ErrNotFound
	}
	d.Alert, d.Description = *a, m.engine.Description(a.RuleID)
	for _, id := range a.EventIDs {
		if ev := m.events[id]; ev != nil {
			d.Events = append(d.Events, ev)
		}
	}
	slices.SortFunc(d.Events, func(a, b *event.Event) int { return a.Time.Compare(b.Time) })
	return d, nil
}

func (m *Monitor) SetStatus(_ context.Context, id, status string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a := m.alerts[id]; a != nil {
		a.Status = status
		return nil
	}
	return store.ErrNotFound
}
