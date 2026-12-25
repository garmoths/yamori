package ship

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func entries(from, to int) string {
	var b strings.Builder
	for i := from; i <= to; i++ {
		fmt.Fprintf(&b, `{"__CURSOR":"c%05d","MESSAGE":"m"}`+"\n", i)
	}
	return b.String()
}

// startJournal imitates journalctl with a file: it prints what follows the cursor, then waits
// for more like the real one, or ends if it should imitate a failure.
func startJournal(t *testing.T, url string, file, then string) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	j := &Journal{Shipper: Shipper{StateFile: file + ".state", URL: url, Client: http.DefaultClient, Poll: 5 * time.Millisecond}}
	j.Command = func(ctx context.Context, args ...string) *exec.Cmd {
		after := ""
		for _, a := range args {
			if c, ok := strings.CutPrefix(a, "--after-cursor="); ok {
				after = c
			}
		}
		return exec.CommandContext(ctx, "sh", "-c", `awk -v after="$1" 'after == "" || on { print } index($0, "\"" after "\"") { on = 1 }' "$2"; exec `+then, "sh", after, file)
	}
	go func() { done <- j.Run(ctx) }()
	return func() {
		t.Helper()
		cancel()
		if err := <-done; err != nil {
			t.Errorf("run: %v", err)
		}
	}
}

func TestJournalResumesAfterCursor(t *testing.T) {
	t.Parallel()
	f := newServer(t, 503)
	p := filepath.Join(t.TempDir(), "journal")
	write(t, p, entries(1, 12_000)) // several batches
	stop := startJournal(t, f.URL, p, "sleep 60")
	f.wait(t, entries(1, 12_000))
	stop()
	write(t, p, entries(12_001, 12_010))
	stop = startJournal(t, f.URL, p, "sleep 60")
	f.wait(t, entries(1, 12_010)) // no repeats, no gaps
	stop()
}

func TestJournalRestartsJournalctl(t *testing.T) {
	t.Parallel()
	f := newServer(t)
	p := filepath.Join(t.TempDir(), "journal")
	write(t, p, entries(1, 3))
	stop := startJournal(t, f.URL, p, "false")
	defer stop()
	f.wait(t, entries(1, 3))
	write(t, p, entries(4, 5))
	f.wait(t, entries(1, 5))
}

// If the agent dies between the server's answer and saving its position, it must send the
// same bytes at the same offset of the same stream. Only then can the server skip them.
func TestJournalRepeatsLookTheSame(t *testing.T) {
	t.Parallel()
	type request struct {
		stream string
		offset int
		body   string
	}
	got := make(chan request, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		b, _ := io.ReadAll(gz)
		n, _ := strconv.Atoi(r.Header.Get("Yamori-Offset"))
		w.WriteHeader(http.StatusAccepted)
		got <- request{r.Header.Get("Yamori-Stream"), n, string(b)}
	}))
	defer srv.Close()
	p := filepath.Join(t.TempDir(), "journal")
	write(t, p, entries(1, 2))
	stop := startJournal(t, srv.URL, p, "sleep 60")
	first := <-got
	var saved []byte
	for range 300 {
		if saved, _ = os.ReadFile(p + ".state"); strings.Contains(string(saved), "c00002") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	write(t, p, entries(3, 4))
	stop = startJournal(t, srv.URL, p, "sleep 60")
	second := <-got
	stop()
	if err := os.WriteFile(p+".state", saved, 0o600); err != nil { // as if it had died before saving
		t.Fatal(err)
	}
	stop = startJournal(t, srv.URL, p, "sleep 60")
	again := <-got
	stop()
	if second != again || second.stream != first.stream || second.offset != len(first.body) || second.body != entries(3, 4) {
		t.Errorf("first %+v\nsecond %+v\nagain %+v", first, second, again)
	}
}

func TestJournalNeedsJournalctl(t *testing.T) {
	t.Parallel()
	j := &Journal{Shipper: Shipper{StateFile: filepath.Join(t.TempDir(), "s")}}
	j.Command = func(ctx context.Context, _ ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "no-such-journalctl")
	}
	if err := j.Run(t.Context()); err == nil {
		t.Error("a missing journalctl must be an error, not an endless retry")
	}
}
