// Package pipeline connects ingestion, detection and storage.
package pipeline

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"nazar/internal/detect"
	"nazar/internal/event"
)

const (
	batchSize = 1000
	batchWait = 100 * time.Millisecond
)

var (
	ErrFull   = errors.New("ingest queue is full")
	ErrClosed = errors.New("pipeline is shutting down")
)

// Sink persists a batch atomically.
type Sink interface {
	Save(context.Context, []*event.Event, []detect.Alert) error
}

// Stats are cumulative counters.
type Stats struct{ Accepted, Rejected, Stored, Failed, Alerts atomic.Int64 }

// Pipeline has a bounded queue and a single consumer. One consumer keeps events in order,
// which temporal correlation depends on.
type Pipeline struct {
	Stats    Stats
	detector atomic.Pointer[detect.Detector]
	sink     Sink
	notify   func([]detect.Alert)
	queue    chan []*event.Event
	slots    chan struct{} // one per queued event
	mu       sync.Mutex
	closed   bool
	done     chan struct{}
}

// New starts the consumer. capacity bounds how many events may wait in memory.
func New(d *detect.Detector, sink Sink, capacity int, notify func([]detect.Alert)) *Pipeline {
	p := &Pipeline{sink: sink, notify: notify, queue: make(chan []*event.Event, capacity),
		slots: make(chan struct{}, capacity), done: make(chan struct{})}
	p.detector.Store(d)
	go p.run()
	return p
}

// Detector returns the active detector.
func (p *Pipeline) Detector() *detect.Detector { return p.detector.Load() }

// SetDetector swaps rules at run time. Correlation windows start empty.
func (p *Pipeline) SetDetector(d *detect.Detector) { p.detector.Store(d) }

// Depth is the number of events waiting.
func (p *Pipeline) Depth() int { return len(p.slots) }

// Submit queues events all-or-nothing, so a client can safely retry a refused batch.
func (p *Pipeline) Submit(evs []*event.Event) error {
	if len(evs) == 0 {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return ErrClosed
	}
	// Submitters are serialized and the consumer only frees slots, so this check holds.
	if cap(p.slots)-len(p.slots) < len(evs) {
		p.Stats.Rejected.Add(int64(len(evs)))
		return ErrFull
	}
	for range evs {
		p.slots <- struct{}{}
	}
	p.queue <- evs
	p.Stats.Accepted.Add(int64(len(evs)))
	return nil
}

// Close stops intake and waits until everything queued is stored.
func (p *Pipeline) Close() {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		close(p.queue)
	}
	p.mu.Unlock()
	<-p.done
}

func (p *Pipeline) run() {
	defer close(p.done)
	for first := range p.queue {
		batch := first
		timeout := time.After(batchWait)
	fill:
		for len(batch) < batchSize {
			select {
			case more, ok := <-p.queue:
				if !ok {
					break fill
				}
				batch = append(batch, more...)
			case <-timeout:
				break fill
			}
		}
		p.flush(batch)
		for range batch {
			<-p.slots
		}
	}
}

func (p *Pipeline) flush(batch []*event.Event) {
	d := p.detector.Load()
	latest := map[string]int{}
	var alerts []detect.Alert
	for _, ev := range batch {
		for _, a := range d.Process(ev) {
			if i, ok := latest[a.ID]; ok { // only the final state of a folded alert matters
				alerts[i] = a
				continue
			}
			latest[a.ID] = len(alerts)
			alerts = append(alerts, a)
		}
	}
	var err error
	for attempt := range 3 {
		if err = p.sink.Save(context.Background(), batch, alerts); err == nil {
			break
		}
		time.Sleep(time.Duration(attempt+1) * 100 * time.Millisecond)
	}
	if err != nil {
		p.Stats.Failed.Add(int64(len(batch)))
		slog.Error("batch lost", "events", len(batch), "alerts", len(alerts), "err", err)
		return
	}
	p.Stats.Stored.Add(int64(len(batch)))
	p.Stats.Alerts.Add(int64(len(alerts)))
	if len(alerts) > 0 && p.notify != nil {
		p.notify(alerts)
	}
}
