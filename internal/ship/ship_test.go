package ship

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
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
	for range 1500 { // the race detector is slow on a busy machine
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
