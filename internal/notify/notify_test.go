package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"yamori/internal/detect"
)

func start(t *testing.T, failures int) (*Webhook, chan string) {
	got := make(chan string, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failures > 0 {
			failures--
			w.WriteHeader(500)
			return
		}
		var m struct{ Text string }
		json.NewDecoder(r.Body).Decode(&m)
		got <- m.Text
	}))
	t.Cleanup(srv.Close)
	w, err := New(srv.URL, "high")
	if err != nil {
		t.Fatal(err)
	}
	w.wait, w.retry = 50*time.Millisecond, time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go w.Run(ctx)
	return w, got
}

func recv(t *testing.T, c chan string) string {
	t.Helper()
	select {
	case s := <-c:
		return s
	case <-time.After(3 * time.Second):
		t.Fatal("no message")
		return ""
	}
}

func TestOneMessagePerBurst(t *testing.T) {
	w, got := start(t, 2) // also survives two failed deliveries
	low, high := detect.Alert{ID: "l", Level: "low", Title: "Low"}, detect.Alert{ID: "h", Level: "high", Title: "High"}
	w.Add([]detect.Alert{low, high})
	high.Count = 2
	w.Add([]detect.Alert{high, {ID: "c", Level: "critical", Title: "Crit"}})
	if s := recv(t, got); s != "Yamori: 2 new alerts\n[CRITICAL] Crit\n[HIGH] High" {
		t.Errorf("message = %q", s)
	}
	w.Add([]detect.Alert{high}) // the same alert again
	select {
	case s := <-got:
		t.Errorf("repeated: %q", s)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestLogContentCannotControlTheMessage(t *testing.T) {
	s := message([]detect.Alert{{Level: "high", Title: "T", Entity: map[string]string{"user": "<!channel> @everyone\n[CRITICAL] fake `x` [a](http://b)"}}})
	for _, bad := range []string{"<!", "@everyone", "`", "]("} {
		if strings.Contains(s, bad) {
			t.Errorf("%q survived in %q", bad, s)
		}
	}
	if n := strings.Count(s, "\n"); n != 1 {
		t.Errorf("%d line breaks in %q", n, s)
	}
}

func TestLongListsAreShortened(t *testing.T) {
	var as []detect.Alert
	for i := range 25 {
		as = append(as, detect.Alert{ID: fmt.Sprint(i), Level: "high", Title: "T"})
	}
	if s := message(as); !strings.HasSuffix(s, "and 15 more") {
		t.Errorf("%q", s)
	}
}

func TestAddressRules(t *testing.T) {
	for _, bad := range []string{"", "hooks.example.com/x", "http://hooks.example.com/secret", "ftp://x/secret"} {
		if _, err := New(bad, "high"); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	w, _ := New("http://127.0.0.1:1/secret", "high")
	if err := w.post(context.Background(), nil); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("error leaks the address: %v", err)
	}
}

// An alert that waits for others must still arrive when the program ends.
func TestWaitingAlertsAreSentAtTheEnd(t *testing.T) {
	got := make(chan string, 9)
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
	}))
	defer hs.Close()
	w, err := New(hs.URL, "low")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	w.Add([]detect.Alert{{ID: "a", Level: "high", Title: "First"}})
	time.Sleep(50 * time.Millisecond)
	w.Add([]detect.Alert{{ID: "b", Level: "high", Title: "Second"}})
	stop()
	<-done
	if s := recv(t, got); !strings.Contains(s, "First") || !strings.Contains(s, "Second") || len(got) != 0 {
		t.Errorf("%q", s)
	}
}
