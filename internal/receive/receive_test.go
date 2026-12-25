package receive

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"yamori/internal/detect"
	"yamori/internal/event"
	"yamori/internal/sigma"
	"yamori/rules"
)

type sink struct {
	mu   sync.Mutex
	evs  []*event.Event
	full bool
}

func (s *sink) submit(evs []*event.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.full {
		return errors.New("full")
	}
	s.evs = append(s.evs, evs...)
	return nil
}

func (s *sink) setFull(v bool) { s.mu.Lock(); s.full = v; s.mu.Unlock() }

func (s *sink) wait(t *testing.T, n int) []*event.Event {
	t.Helper()
	for range 1000 {
		s.mu.Lock()
		if len(s.evs) >= n {
			defer s.mu.Unlock()
			return s.evs
		}
		s.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%d events, want %d", len(s.evs), n)
	return nil
}

func start(t *testing.T, allow string, cfg Config) (*Receiver, *sink) {
	t.Helper()
	s := &sink{}
	cfg.Allow = []netip.Prefix{netip.MustParsePrefix(allow)}
	r, err := Listen(cfg, s.submit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sync.OnceFunc(r.Close))
	return r, s
}

func dial(t *testing.T, network, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func at(r *Receiver, i int) string { _, a, _ := strings.Cut(r.Addrs()[i], " "); return a }

func TestFramings(t *testing.T) {
	t.Parallel()
	r, s := start(t, "127.0.0.0/8", Config{Addr: "127.0.0.1:0"})
	c := dial(t, "tcp", at(r, 1))
	one, two := "<38>Dec 24 10:00:00 sw-1 app: first\nstill first", "<38>Dec 24 10:00:00 sw-1 app: "+strings.Repeat("x", 90_000)
	fmt.Fprintf(c, "%d %s<13>second\n\n%s\n<13>last", len(one), one, two)
	c.(*net.TCPConn).CloseWrite()
	evs := s.wait(t, 4)
	if evs[0].Message != "first still first" || evs[0].Host != "sw-1" || evs[1].Message != "second" || evs[1].Host != "127.0.0.1" ||
		!strings.HasPrefix(evs[2].Message, "xxx") || evs[3].Message != "last" {
		t.Errorf("%q %q %.40q %q", evs[0].Message, evs[1].Message, evs[2].Message, evs[3].Message)
	}
	for _, ev := range evs {
		if ev.Fields["agent"] != "syslog/127.0.0.1" {
			t.Errorf("origin %v", ev.Fields["agent"])
		}
	}
	bad := dial(t, "tcp", at(r, 1))
	fmt.Fprint(bad, "99999999 <13>x")
	if _, err := bufio.NewReader(bad).ReadByte(); err == nil {
		t.Error("connection with a broken length stays open")
	}
}

func TestOnlyAllowedAddresses(t *testing.T) {
	t.Parallel()
	r, s := start(t, "10.0.0.0/8", Config{Addr: "127.0.0.1:0"})
	fmt.Fprint(dial(t, "udp", at(r, 0)), "<13>hello")
	if _, err := bufio.NewReader(dial(t, "tcp", at(r, 1))).ReadByte(); err == nil {
		t.Error("connection accepted")
	}
	for range 200 {
		if len(r.Senders()) > 0 && r.Senders()[0].Messages == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := r.Senders(); len(got) != 1 || got[0].Allowed || got[0].Messages != 2 {
		t.Errorf("%+v", got)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.evs) > 0 {
		t.Errorf("stored: %v", s.evs[0].Message)
	}
}

func TestForgedAddressesDoNotFillMemory(t *testing.T) {
	t.Parallel()
	r, _ := start(t, "10.0.0.0/8", Config{Addr: "127.0.0.1:0"})
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("203.0.113.1")
	for range 5000 {
		r.note(a, "h", r.admit(a))
		r.admit(b)
		a, b = a.Next(), b.Next()
	}
	if n := len(r.Senders()); n != maxSenders+maxRefused {
		t.Errorf("%d senders remembered", n)
	}
}

// While storage is stuck, TCP senders wait and nothing is lost. After Close every message
// that was read has been handed over.
func TestTCPWaitsWhenStorageIsFull(t *testing.T) {
	t.Parallel()
	r, s := start(t, "127.0.0.0/8", Config{Addr: "127.0.0.1:0"})
	s.setFull(true)
	const n = 60_000
	c := dial(t, "tcp", at(r, 1))
	sent := make(chan error, 1)
	go func() {
		w := bufio.NewWriter(c)
		for i := range n {
			fmt.Fprintf(w, "<13>message %d\n", i)
		}
		sent <- w.Flush()
	}()
	time.Sleep(300 * time.Millisecond)
	s.setFull(false)
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	for i, ev := range s.wait(t, n) {
		if want := fmt.Sprintf("message %d", i); ev.Message != want {
			t.Fatalf("got %q, want %q", ev.Message, want)
		}
	}
	if r.Lost() != 0 {
		t.Errorf("%d lost", r.Lost())
	}
}

func TestUDPLossIsCounted(t *testing.T) {
	t.Parallel()
	r, s := start(t, "127.0.0.0/8", Config{Addr: "127.0.0.1:0"})
	s.setFull(true)
	c := dial(t, "udp", at(r, 0))
	for i := 0; r.Lost() == 0; i++ {
		if i > 2_000_000 {
			t.Fatal("no loss counted")
		}
		c.Write([]byte("<13>x"))
	}
	s.setFull(false)
}

func TestTLS(t *testing.T) {
	t.Parallel()
	web := httptest.NewUnstartedServer(nil)
	web.StartTLS()
	defer web.Close()
	r, s := start(t, "127.0.0.0/8", Config{TLSAddr: "127.0.0.1:0", TLS: &tls.Config{Certificates: web.TLS.Certificates}})
	c, err := tls.Dial("tcp", at(r, 0), &tls.Config{RootCAs: web.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, "<13>secret\n")
	if m := s.wait(t, 1)[0].Message; m != "secret" {
		t.Errorf("%q", m)
	}
}

func TestLossRaisesAnAlert(t *testing.T) {
	t.Parallel()
	e, err := sigma.LoadFS(rules.Files)
	if err != nil {
		t.Fatal(err)
	}
	if a := detect.New(e).Process(lostEvent(3)); len(a) != 1 || a[0].Title != "Syslog Messages Lost" {
		t.Errorf("%+v", a)
	}
}

// Devices that send no priority begin with a date or a counter, which is not a length.
func TestLinesThatStartWithADigit(t *testing.T) {
	t.Parallel()
	r, s := start(t, "127.0.0.0/8", Config{Addr: "127.0.0.1:0"})
	c := dial(t, "tcp", at(r, 1))
	fmt.Fprint(c, "2026-12-25T13:00:00+03:00 sw-1 app: one\n123: %SYS-5-CONFIG_I: two\n12 monkeys\n1234567890123456 x\n5 <1>ab7 <1>last")
	c.(*net.TCPConn).CloseWrite()
	evs := s.wait(t, 6)
	for i, want := range []string{"one", "two", "12 monkeys", "1234567890123456 x", "ab", "last"} {
		if !strings.Contains(evs[i].Message, want) {
			t.Errorf("%d: %q", i, evs[i].Message)
		}
	}
	if evs[0].Host != "sw-1" {
		t.Errorf("host %q", evs[0].Host)
	}
}

func TestOneSenderCannotFillTheListOfMachines(t *testing.T) {
	t.Parallel()
	r, _ := start(t, "127.0.0.0/8", Config{Addr: "127.0.0.1:0"})
	hosts, now := map[string]bool{}, time.Now().Format("Jan _2 15:04:05")
	for i := range 2 * maxNames {
		ev, _ := r.read(fmt.Appendf(nil, "<13>%s forged-%d app: x", now, i), netip.MustParseAddr("10.0.0.1"))
		hosts[ev.Host] = true
	}
	if len(hosts) != maxNames+1 || !hosts["10.0.0.1"] {
		t.Errorf("%d machines", len(hosts))
	}
	if ev, _ := r.read([]byte("<13>"+now+" real app: x"), netip.MustParseAddr("10.0.0.2")); ev.Host != "real" {
		t.Errorf("another sender: %q", ev.Host)
	}
}
