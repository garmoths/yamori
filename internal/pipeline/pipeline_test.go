package pipeline

import (
	"context"
	"errors"
	"maps"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"yamori/internal/detect"
	"yamori/internal/event"
	"yamori/internal/sigma"
)

type fakeSink struct {
	mu     sync.Mutex
	gate   chan struct{}
	fail   int
	events int
	alerts []detect.Alert
	pos    map[string]int64
}

func (f *fakeSink) Position(_ context.Context, stream string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pos[stream], nil
}

func (f *fakeSink) Save(_ context.Context, e []*event.Event, a []detect.Alert, pos map[string]int64) error {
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
	if f.pos == nil {
		f.pos = map[string]int64{}
	}
	maps.Copy(f.pos, pos)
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
	if p.Broken() {
		t.Error("still called broken after storing worked")
	}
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

func TestRepeatedDeliveryIsCountedOnce(t *testing.T) {
	s := &fakeSink{}
	p := New(detector(t), s, 100, nil)
	send := func(stream string, offsets ...int64) {
		t.Helper()
		if _, err := p.SubmitFrom(batch(len(offsets)), Source{stream, offsets, offsets[len(offsets)-1] + 10}); err != nil {
			t.Fatal(err)
		}
	}
	send("a", 0, 10, 20)
	send("a", 0, 10, 20)      // identical retry, possibly in the same flush
	send("a", 10, 20, 30)     // retry with a different split
	send("b", 0, 10)          // another file starts at zero as well
	time.Sleep(3 * batchWait) // force the next one into a later flush
	send("a", 30, 40)
	p.Close()
	if s.events != 7 {
		t.Errorf("stored %d events, want 5 from a and 2 from b", s.events)
	}
	if c := s.alerts[len(s.alerts)-1].Count; c != 7 {
		t.Errorf("detection counted %d, want 7", c)
	}
}
