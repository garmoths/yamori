package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
	s := new(Webhook).message([]detect.Alert{{Level: "high", Title: "T", Entity: map[string]string{"user": "<!channel> @everyone\n[CRITICAL] fake `x` [a](http://b)"}}}, false)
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
	if s := new(Webhook).message(as, false); !strings.HasSuffix(s, "and 15 more") {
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
	if err := w.post(context.Background(), "x", false); err == nil || strings.Contains(err.Error(), "secret") {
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

type box struct {
	mu   sync.Mutex
	kept []detect.Alert
}

func (b *box) Load() []detect.Alert { b.mu.Lock(); defer b.mu.Unlock(); return b.kept }
func (b *box) Save(a []detect.Alert) {
	b.mu.Lock()
	b.kept = slices.Clone(a)
	b.mu.Unlock()
}

// Attacks and outages often come together. What cannot be sent now is sent later, also after a restart.
func TestUndeliveredAlertsAreKept(t *testing.T) {
	var down atomic.Bool
	down.Store(true)
	got := make(chan string, 9)
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			w.WriteHeader(503)
			return
		}
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
	}))
	defer hs.Close()
	kept := &box{}
	run := func() (*Webhook, func()) {
		w, err := New(hs.URL, "low")
		if err != nil {
			t.Fatal(err)
		}
		w.wait, w.retry, w.pause, w.Outbox = time.Millisecond, time.Millisecond, 20*time.Millisecond, kept
		ctx, stop := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { w.Run(ctx); close(done) }()
		return w, func() { stop(); <-done }
	}
	until := func(what string, ok func() bool) {
		t.Helper()
		for range 200 {
			if ok() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("timed out: " + what)
	}
	w, stop := run()
	w.Add([]detect.Alert{{ID: "old", Level: "high", Title: "Too old", LastSeen: time.Now().Add(-25 * time.Hour)}, {ID: "a", Level: "high", Title: "First", LastSeen: time.Now()}})
	until("kept", func() bool { return len(kept.Load()) == 1 })
	if s := w.Status(); s.Waiting != 1 || !strings.Contains(s.Problem, "503") || s.Sent != nil {
		t.Errorf("status %+v", s)
	}
	stop()
	w, stop = run()
	defer stop()
	w.Add([]detect.Alert{{ID: "b", Level: "high", Title: "Second", LastSeen: time.Now()}})
	until("both kept", func() bool { return len(kept.Load()) == 2 })
	down.Store(false)
	if s := recv(t, got); !strings.Contains(s, "First") || !strings.Contains(s, "Second") || !strings.Contains(s, "Sent late") {
		t.Errorf("%q", s)
	}
	until("nothing left", func() bool {
		s := w.Status()
		return len(kept.Load()) == 0 && s.Waiting == 0 && s.Problem == "" && s.Sent != nil
	})
	time.Sleep(60 * time.Millisecond)
	if len(got) != 0 {
		t.Errorf("sent again: %q", <-got)
	}
}

func TestTelegramAndNtfy(t *testing.T) {
	alert := []detect.Alert{{ID: "a1", Level: "critical", Title: "SSH Brute Force"}}
	for _, bad := range []string{"https://ntfy.sh/", "https://api.telegram.org/bot1:x/sendMessage", "https://api.telegram.org/bot1:x?chat_id=5", "ntfy+http://push.example/x"} {
		if _, err := New(bad, "high"); err == nil {
			t.Errorf("%s is accepted", bad)
		}
	}
	tg, err := New("https://api.telegram.org/bot1:x/sendMessage?chat_id=-5", "high")
	if err != nil {
		t.Fatal(err)
	}
	tg.Link, tg.Words = "https://siem.example", map[string]string{"SSH Brute Force": "SSH şifre tahmini", "Critical": "Kritik", "%s: %d new alert": "%s: %d yeni alarm"}
	var m struct{ Chat_id, Text string }
	if err := json.Unmarshal(tg.payload(tg.message(alert, false)), &m); err != nil {
		t.Fatal(err)
	}
	if want := "Yamori: 1 yeni alarm\n[KRİTİK] SSH şifre tahmini\nhttps://siem.example/#/alerts/a1"; m.Chat_id != "-5" || m.Text != want || strings.Contains(tg.url, "?") {
		t.Errorf("%+v to %s", m, tg.url)
	}
	got := make(chan string, 1)
	hs := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- r.URL.Path + " " + r.Header.Get("Priority") + " " + string(b)
	}))
	defer hs.Close()
	n, err := New("ntfy+"+hs.URL+"/topic", "high")
	if err != nil {
		t.Fatal(err)
	}
	if !n.deliver(t.Context(), alert) {
		t.Fatal("not delivered")
	}
	if s := recv(t, got); s != "/topic urgent Yamori: 1 new alert\n[CRITICAL] SSH Brute Force" {
		t.Errorf("%q", s)
	}
}
