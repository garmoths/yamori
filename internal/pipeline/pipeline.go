// Package pipeline connects ingestion, detection and storage.
package pipeline

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"yamori/internal/detect"
	"yamori/internal/event"
)

const (
	batchSize = 1000
	batchWait = 100 * time.Millisecond
)

var (
	ErrFull   = errors.New("ingest queue is full")
	ErrClosed = errors.New("pipeline is shutting down")
)

// Sink persists a batch atomically, together with how far each stream has been read.
type Sink interface {
	Save(ctx context.Context, evs []*event.Event, alerts []detect.Alert, positions map[string]int64) error
	Position(ctx context.Context, stream string) (int64, error)
}

// Source locates events in a file that an agent follows. Offsets[i] is where event i starts
// and End is where the batch ends. The zero value means the sender gave no position.
type Source struct {
	Stream  string
	Offsets []int64
	End     int64
}

// Stats are cumulative counters.
type Stats struct{ Accepted, Rejected, Stored, Failed, Alerts atomic.Int64 }

type item struct {
	events []*event.Event
	source Source
	done   chan error
}

// Pipeline has a bounded queue and a single consumer. One consumer keeps events in order,
// which temporal correlation depends on.
type Pipeline struct {
	Stats    Stats
	detector atomic.Pointer[detect.Detector]
	enrich   atomic.Pointer[func(*event.Event)]
	sink     Sink
	notify   func([]detect.Alert)
	queue    chan item
	slots    chan struct{} // one per queued event
	mu       sync.Mutex
	closed   bool
	broken   atomic.Bool // the last batch was not stored
	done     chan struct{}
}

// New starts the consumer. capacity bounds how many events may wait in memory.
func New(d *detect.Detector, sink Sink, capacity int, notify func([]detect.Alert)) *Pipeline {
	p := &Pipeline{sink: sink, notify: notify, queue: make(chan item, capacity),
		slots: make(chan struct{}, capacity), done: make(chan struct{})}
	p.detector.Store(d)
	go p.run()
	return p
}

// Detector returns the active detector.
func (p *Pipeline) Detector() *detect.Detector { return p.detector.Load() }

// SetDetector swaps rules at run time. A detector made by detect.Replace keeps what the
// correlations that did not change have counted.
func (p *Pipeline) SetDetector(d *detect.Detector) { p.detector.Store(d) }

// Enrich sets a function that completes each event before detection, always from one goroutine.
func (p *Pipeline) Enrich(f func(*event.Event)) { p.enrich.Store(&f) }

// Broken reports whether storing failed the last time.
func (p *Pipeline) Broken() bool { return p.broken.Load() }

// Depth is the number of events waiting.
func (p *Pipeline) Depth() int { return len(p.slots) }

// Submit queues events all-or-nothing, so a client can safely retry a refused batch.
// The returned channel yields the storage result once; callers may ignore it.
func (p *Pipeline) Submit(evs []*event.Event) (<-chan error, error) {
	return p.SubmitFrom(evs, Source{})
}

// SubmitFrom also skips events the same stream has already delivered.
func (p *Pipeline) SubmitFrom(evs []*event.Event, src Source) (<-chan error, error) {
	done := make(chan error, 1)
	if len(evs) == 0 {
		done <- nil
		return done, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, ErrClosed
	}
	// Submitters are serialized and the consumer only frees slots, so this check holds.
	if cap(p.slots)-len(p.slots) < len(evs) {
		p.Stats.Rejected.Add(int64(len(evs)))
		return nil, ErrFull
	}
	for range evs {
		p.slots <- struct{}{}
	}
	p.queue <- item{evs, src, done}
	p.Stats.Accepted.Add(int64(len(evs)))
	return done, nil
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
		items, n := []item{first}, len(first.events)
		timeout := time.After(batchWait)
	fill:
		for n < batchSize {
			select {
			case more, ok := <-p.queue:
				if !ok {
					break fill
				}
				items, n = append(items, more), n+len(more.events)
			case <-timeout:
				break fill
			}
		}
		batch, positions, err := p.fresh(items)
		if err == nil {
			err = p.flush(batch, positions)
		} else {
			p.Stats.Failed.Add(int64(n))
			slog.Error("stream position not readable", "err", err)
		}
		p.broken.Store(err != nil)
		for _, it := range items {
			it.done <- err
		}
		for range n {
			<-p.slots
		}
	}
}

// fresh drops events that were stored before. It runs on the single consumer, so a retry
// that overtakes its original request is still recognized.
func (p *Pipeline) fresh(items []item) ([]*event.Event, map[string]int64, error) {
	var batch []*event.Event
	positions := map[string]int64{}
	for _, it := range items {
		src := it.source
		if src.Stream == "" {
			batch = append(batch, it.events...)
			continue
		}
		at, ok := positions[src.Stream]
		if !ok {
			var err error
			if at, err = p.sink.Position(context.Background(), src.Stream); err != nil {
				return nil, nil, err
			}
		}
		for i, ev := range it.events {
			if src.Offsets[i] >= at {
				batch = append(batch, ev)
			}
		}
		positions[src.Stream] = max(at, src.End)
	}
	return batch, positions, nil
}

func (p *Pipeline) flush(batch []*event.Event, positions map[string]int64) error {
	d := p.detector.Load()
	latest := map[string]int{}
	var alerts []detect.Alert
	enrich := p.enrich.Load()
	for _, ev := range batch {
		if enrich != nil {
			(*enrich)(ev)
		}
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
		if err = p.sink.Save(context.Background(), batch, alerts, positions); err == nil {
			break
		}
		time.Sleep(time.Duration(attempt+1) * 100 * time.Millisecond)
	}
	if err != nil {
		p.Stats.Failed.Add(int64(len(batch)))
		slog.Error("batch not stored", "events", len(batch), "alerts", len(alerts), "err", err)
		return err
	}
	p.Stats.Stored.Add(int64(len(batch)))
	p.Stats.Alerts.Add(int64(len(alerts)))
	if len(alerts) > 0 && p.notify != nil {
		p.notify(alerts)
	}
	return nil
}
