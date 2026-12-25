package ship

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeServer skips repeats by their position, as the real server does.
type fakeServer struct {
	*httptest.Server
	mu     sync.Mutex
	got    strings.Builder
	status []int // answers to give before accepting
	at     map[string]int
}

func newServer(t *testing.T, status ...int) *fakeServer {
	f := &fakeServer{status: status, at: map[string]int{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.status) > 0 {
			w.WriteHeader(f.status[0])
			f.status = f.status[1:]
			return
		}
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		b, err := io.ReadAll(gz)
		stream := r.Header.Get("Yamori-Stream")
		start, _ := strconv.Atoi(r.Header.Get("Yamori-Offset"))
		if known := f.at[stream]; err != nil || start > known {
			t.Errorf("batch starts at %d, but only %d bytes are known: %v", start, known, err)
		} else {
			f.got.Write(b[min(len(b), known-start):])
			f.at[stream] = max(known, start+len(b))
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeServer) wait(t *testing.T, want string) {
	t.Helper()
	got := ""
	for range 800 { // the race detector is slow on a busy machine
		f.mu.Lock()
		got = f.got.String()
		f.mu.Unlock()
		if got == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("server received %q, want %q", got, want)
}

func run(t *testing.T, f *fakeServer, path string) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	s := &Shipper{Path: path, StateFile: path + ".state", URL: f.URL, Client: f.Client(), Poll: 5 * time.Millisecond}
	go func() { done <- s.Run(ctx) }()
	stop = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("run: %v", err)
		}
	})
	t.Cleanup(stop)
	return stop
}

func write(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func TestFollowResumeAndRotate(t *testing.T) {
	t.Parallel()
	f := newServer(t)
	p := filepath.Join(t.TempDir(), "auth.log")
	write(t, p, "one\ntwo\npart")
	stop := run(t, f, p)
	f.wait(t, "one\ntwo\n") // the unfinished line is held back
	write(t, p, "ial\n")
	f.wait(t, "one\ntwo\npartial\n")
	stop()

	write(t, p, "while down\n")
	run(t, f, p)
	f.wait(t, "one\ntwo\npartial\nwhile down\n") // no repeats, no gaps

	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	write(t, p+".1", "late\n") // daemons keep writing to the old file for a moment
	time.Sleep(50 * time.Millisecond)
	write(t, p, "new file\n")
	f.wait(t, "one\ntwo\npartial\nwhile down\nlate\nnew file\n")
}

func TestTruncateInPlace(t *testing.T) {
	t.Parallel()
	f := newServer(t)
	p := filepath.Join(t.TempDir(), "x.log")
	write(t, p, "a long first line\n")
	run(t, f, p)
	f.wait(t, "a long first line\n")
	if err := os.Truncate(p, 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	write(t, p, "b\n")
	f.wait(t, "a long first line\nb\n")
}

func TestRetriesUntilAccepted(t *testing.T) {
	t.Parallel()
	f := newServer(t, 500, 429, 503)
	p := filepath.Join(t.TempDir(), "x.log")
	var want strings.Builder
	for i := range 12_000 { // several batches, order must survive the retries
		fmt.Fprintf(&want, "line %d\n", i)
	}
	write(t, p, want.String())
	run(t, f, p)
	f.wait(t, want.String())
}

func TestStopsOnBadToken(t *testing.T) {
	t.Parallel()
	f := newServer(t, 401)
	p := filepath.Join(t.TempDir(), "x.log")
	write(t, p, "a\n")
	s := &Shipper{Path: p, StateFile: p + ".state", URL: f.URL, Client: f.Client(), Poll: time.Millisecond}
	if err := s.Run(context.Background()); !errors.Is(err, errRejected) {
		t.Errorf("err = %v", err)
	}
	if b, _ := os.ReadFile(p + ".state"); !strings.Contains(string(b), `"offset":0`) {
		t.Errorf("position moved for a batch that was never accepted: %s", b)
	}
}

func rename(t *testing.T, from, to string, age time.Duration) {
	t.Helper()
	if err := errors.Join(os.Rename(from, to), os.Chtimes(to, time.Time{}, time.Now().Add(-age))); err != nil {
		t.Fatal(err)
	}
}

// What was written between the last look and a rotation is in the renamed file.
func TestRotatedWhileStopped(t *testing.T) {
	t.Parallel()
	f := newServer(t)
	p := filepath.Join(t.TempDir(), "auth.log")
	write(t, p+".2", "older file, never read here\n")
	write(t, p+".5.gz", "not text")
	write(t, p, "one\n")
	stop := run(t, f, p)
	f.wait(t, "one\n")
	stop()
	write(t, p, "two\n")
	rename(t, p, p+"-20261223", 2*time.Hour)
	write(t, p, "three\n")
	rename(t, p, p+"-20261224", time.Hour) // rotated twice
	write(t, p, "four\n")
	if err := os.Chtimes(p+".2", time.Time{}, time.Now().Add(-9*time.Hour)); err != nil {
		t.Fatal(err)
	}
	stop = run(t, f, p)
	f.wait(t, "one\ntwo\nthree\nfour\n")
	stop()
	run(t, f, p)
	write(t, p, "five\n")
	f.wait(t, "one\ntwo\nthree\nfour\nfive\n")
}

// copytruncate: the file has grown beyond the old position before the next look.
func TestTruncatedAndGrown(t *testing.T) {
	t.Parallel()
	f := newServer(t)
	p := filepath.Join(t.TempDir(), "x.log")
	write(t, p, "a1\na2\n")
	stop := run(t, f, p)
	f.wait(t, "a1\na2\n")
	stop() // so that everything below happens between two looks
	write(t, p+".1", "a1\na2\na3\n")
	if err := os.Truncate(p, 0); err != nil {
		t.Fatal(err)
	}
	write(t, p, "b1\nb2\nb3\nb4\n")
	run(t, f, p)
	f.wait(t, "a1\na2\na3\nb1\nb2\nb3\nb4\n")

	// The same while the agent runs, without a copy.
	s := &Shipper{Path: filepath.Join(t.TempDir(), "y.log"), Poll: time.Millisecond}
	var got strings.Builder
	s.Sink = func(b []byte) { got.Write(b) }
	write(t, s.Path, "a1\n")
	step := func() {
		for more := true; more; {
			var err error
			if more, err = s.step(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
	}
	step()
	if err := os.Truncate(s.Path, 0); err != nil {
		t.Fatal(err)
	}
	write(t, s.Path, "b1\nb2\n")
	step()
	if got.String() != "a1\nb1\nb2\n" {
		t.Errorf("%q", got.String())
	}
}

// A proxy that limits the size of requests must not stop the agent for good.
func TestSmallerRequestsWhenRefused(t *testing.T) {
	t.Parallel()
	f := newServer(t)
	inner := f.Config.Handler
	var refused int
	f.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if len(b) > 20<<10 {
			refused++
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(b))
		inner.ServeHTTP(w, r)
	})
	var want strings.Builder
	r := rand.New(rand.NewPCG(1, 1))
	for range 5000 { // does not compress well
		fmt.Fprintf(&want, "%x %x\n", r.Uint64(), r.Uint64())
	}
	p := filepath.Join(t.TempDir(), "x.log")
	write(t, p, want.String())
	run(t, f, p)
	f.wait(t, want.String())
	if refused == 0 || refused > 8 {
		t.Errorf("%d requests were refused", refused)
	}
}

// The answer to the first batch was lost, then the log was rotated. Neither file may be
// mistaken for the other.
func TestRotatedBeforeTheFirstAnswer(t *testing.T) {
	t.Parallel()
	f := newServer(t)
	p := filepath.Join(t.TempDir(), "x.log")
	write(t, p, "one\n")
	stop := run(t, f, p)
	f.wait(t, "one\n")
	stop()
	b, err := os.ReadFile(p + ".state")
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.Replace(b, []byte(`"offset":4`), []byte(`"offset":0`), 1)
	if err := os.WriteFile(p+".state", b, 0o600); err != nil {
		t.Fatal(err)
	}
	rename(t, p, p+".1", time.Minute)
	write(t, p, "a new file\n")
	run(t, f, p)
	f.wait(t, "one\na new file\n")
}
