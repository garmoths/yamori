package pipeline

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"nazar/internal/detect"
	"nazar/internal/event"
	"nazar/internal/sigma"
)

type fakeSink struct {
	mu     sync.Mutex
	gate   chan struct{}
	fail   int
	events int
	alerts []detect.Alert
}

func (f *fakeSink) Save(_ context.Context, e []*event.Event, a []detect.Alert) error {
	if f.gate != nil {
		<-f.gate
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail > 0 {
		f.fail--
		return errors.New("disk busy")
	}
	f.events += len(e)
	f.alerts = append(f.alerts, a...)
	return nil
}

func detector(t *testing.T) *detect.Detector {
	e, err := sigma.LoadFS(fstest.MapFS{"r.yml": {Data: []byte("title: t\nid: r\ndetection: {s: {a: 1}, condition: s}\n")}})
	if err != nil {
		t.Fatal(err)
	}
	return detect.New(e)
}

func batch(n int) []*event.Event {
	out := make([]*event.Event, n)
	for i := range out {
		out[i] = &event.Event{ID: event.NewID(), Time: time.Now(), Fields: map[string]any{"a": "1"}}
	}
	return out
}

func TestCloseDrainsQueue(t *testing.T) {
	s := &fakeSink{}
	p := New(detector(t), s, 10000, nil)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				if _, err := p.Submit(batch(10)); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	p.Close()
	if s.events != 1600 || p.Depth() != 0 {
		t.Errorf("stored %d events, depth %d", s.events, p.Depth())
	}
	if last := s.alerts[len(s.alerts)-1]; last.Count != 1600 {
		t.Errorf("folded count = %d, want 1600", last.Count)
	}
	if _, err := p.Submit(batch(1)); err != ErrClosed {
		t.Errorf("submit after close: %v", err)
	}
}

func TestBackpressureIsAllOrNothing(t *testing.T) {
	s := &fakeSink{gate: make(chan struct{})}
	p := New(detector(t), s, 10, nil)
	if _, err := p.Submit(batch(8)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Submit(batch(5)); err != ErrFull {
		t.Errorf("err = %v, want ErrFull", err)
	}
	if _, err := p.Submit(batch(2)); err != nil {
		t.Errorf("remaining space refused: %v", err)
	}
	close(s.gate)
	p.Close()
	if s.events != 10 {
		t.Errorf("stored %d, want 10", s.events)
	}
}

func TestTransientStorageErrorIsRetried(t *testing.T) {
	s := &fakeSink{fail: 2}
	p := New(detector(t), s, 10, nil)
	p.Submit(batch(3))
	p.Close()
	if s.events != 3 || p.Stats.Failed.Load() != 0 {
		t.Errorf("stored %d, failed %d", s.events, p.Stats.Failed.Load())
	}
}

func TestSubmitterLearnsWhetherEventsWereStored(t *testing.T) {
	s := &fakeSink{fail: 3} // more failures than the pipeline retries
	p := New(detector(t), s, 10, nil)
	defer p.Close()
	for i, wantErr := range []bool{true, false} {
		done, err := p.Submit(batch(2))
		if err != nil {
			t.Fatal(err)
		}
		if err := <-done; (err != nil) != wantErr {
			t.Errorf("batch %d: err = %v, want failure %v", i, err, wantErr)
		}
	}
}
