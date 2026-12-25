package console

import (
	"context"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"yamori/internal/build"
	"yamori/internal/detect"
	"yamori/internal/event"
	"yamori/internal/sigma"
	"yamori/internal/store"
	"yamori/rules"
	"yamori/web"
)

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"plain ğüş":                   "plain ğüş",
		"\x1b[2J\x1b]0;owned\x07gone": "?[2J?]0;owned?gone",
		"a\nb\tc\rd":                  "a b c d",
		"evil\u202etxt.exe":           "eviltxt.exe",
		"\u009b31mred":                "?31mred",
		"z\u0301\u200b":               "z",
	} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFitAndWrap(t *testing.T) {
	for _, s := range []string{"", "abc", "çğıöşü", "日本語のログ", "a日b本c語", strings.Repeat("x", 50)} {
		for w := range 12 {
			if got := Width(Fit(s, w)); got != w {
				t.Errorf("Fit(%q, %d) has width %d", s, w, got)
			}
			for _, l := range Wrap(s, w) {
				if Width(l) > max(w, 2) { // a wide character does not fit into one column
					t.Errorf("Wrap(%q, %d) has the line %q", s, w, l)
				}
			}
		}
	}
	if got := Wrap("one two  three", 7); !slices.Equal(got, []string{"one two", "three"}) {
		t.Errorf("%q", got)
	}
}

// The terminal takes the Turkish texts from the web interface, so reading them must not break.
func TestTurkish(t *testing.T) {
	e, err := sigma.LoadFS(rules.Files)
	if err != nil {
		t.Fatal(err)
	}
	known, p := web.Turkish(), Printer{Turkish: true}
	check := func(s string) {
		if known[s] == "" {
			t.Errorf("no Turkish text for %q", s)
		}
	}
	for _, r := range e.Rules {
		check(r.Title)
	}
	for _, c := range e.Correlations {
		check(c.Title)
	}
	for _, l := range sigma.Levels {
		check(strings.ToUpper(l[:1]) + l[1:])
	}
	if got := p.T("Brute Force Against Yamori"); got != build.Name+" girişinde şifre tahmini saldırısı" {
		t.Errorf("%q", got)
	}
	if got := strings.TrimSpace(p.Level("critical")); got != "KRİTİK" {
		t.Errorf("%q", got)
	}
}

func sample(n int) (out []store.StoredAlert) {
	now := time.Now()
	for i := range n {
		id := string(rune('a' + i))
		out = append(out, store.StoredAlert{Status: "open", Alert: detect.Alert{ID: id, Title: "Alert \x1b[31m" + id, Level: sigma.Levels[i%5], Count: i + 1,
			Entity: map[string]string{"src_ip": "203.0.113.7", "user": "root", "host": "web日本\x1b]0;x\x07"}, LastSeen: now.Add(-time.Duration(i) * time.Minute), Tags: []string{"attack.t1110.001"}}})
	}
	return out
}

var colour = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// Whatever is on screen: the right number of lines, none too long, no foreign escape sequence.
func TestDrawFits(t *testing.T) {
	for _, size := range [][2]int{{120, 30}, {80, 24}, {60, 12}, {40, 8}, {20, 5}, {300, 80}} {
		for _, p := range []Printer{{}, {Color: true, Turkish: true}} {
			for name, s := range map[string]*screen{
				"loading": {}, "empty": {loaded: true}, "few": {loaded: true, all: sample(3)}, "many": {loaded: true, all: sample(26), selected: "z", online: true},
				"typing": {loaded: true, all: sample(3), typing: true, find: "日本"}, "problem": {loaded: true, note: "x\x1b[2J"},
				"detail": {loaded: true, detail: &Detail{Alert: sample(1)[0], Description: strings.Repeat("long text ", 60),
					Events: []*event.Event{{Message: strings.Repeat("y", 900) + "\x1b[2J"}, {Fields: map[string]any{"a": "\x07"}}}}, scroll: 999},
			} {
				s.Printer, s.name = p, "host.example"
				lines := s.draw(size[0], size[1])
				if len(lines) != size[1] {
					t.Errorf("%s at %v: %d lines", name, size, len(lines))
				}
				for _, l := range lines {
					plain := colour.ReplaceAllString(l, "")
					if strings.ContainsAny(plain, "\x1b\x07") || Width(plain) > size[0] {
						t.Errorf("%s at %v: bad line %q", name, size, l)
					}
				}
			}
		}
	}
}

func TestDecode(t *testing.T) {
	for in, want := range map[string][]string{
		"\x1b[A": {"up"}, "\x1b": {"esc"}, "jk\r": {"j", "k", "enter"}, "\x1b[6~q": {"pgdn", "q"}, "ş\x7f": {"ş", "backspace"},
		"\x1b[1;5C": nil, "\x03": {"ctrl-c"}, "\x1b[": {"esc", "["}, "\x01": nil,
	} {
		if got := decode([]byte(in)); !slices.Equal(got, want) {
			t.Errorf("decode(%q) = %q, want %q", in, got, want)
		}
	}
}

type fakeBoard struct {
	alerts  []store.StoredAlert
	changed chan struct{}
	calls   chan string
	fail    bool
}

func (b *fakeBoard) Name() string             { return "test" }
func (b *fakeBoard) Online() bool             { return true }
func (b *fakeBoard) Changed() <-chan struct{} { return b.changed }
func (b *fakeBoard) Alerts(context.Context) ([]store.StoredAlert, map[string]int, error) {
	b.calls <- "list"
	return b.alerts, nil, nil
}
func (b *fakeBoard) Detail(_ context.Context, id string) (Detail, error) {
	b.calls <- "open " + id
	return Detail{Alert: b.alerts[0]}, nil
}
func (b *fakeBoard) SetStatus(_ context.Context, id, status string) error {
	b.calls <- status + " " + id
	if b.fail {
		return errors.New("your role does not allow this")
	}
	return nil
}

func TestLoop(t *testing.T) {
	b := &fakeBoard{alerts: sample(5), changed: make(chan struct{}, 1), calls: make(chan string, 9), fail: true}
	keys, done, s := make(chan string), make(chan error, 1), &screen{Printer: Printer{}}
	r, w := io.Pipe()
	frames := make(chan string, 100)
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, err := r.Read(buf)
			if err != nil {
				return
			}
			frames <- string(buf[:n])
		}
	}()
	go func() { done <- loop(t.Context(), s, b, keys, func() (int, int) { return 100, 20 }, w) }()
	expect := func(call string) {
		t.Helper()
		select {
		case got := <-b.calls:
			if got != call {
				t.Fatalf("the board was asked for %q, want %q", got, call)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no %q", call)
		}
	}
	shown := func(text string) {
		t.Helper()
		for {
			select {
			case f := <-frames:
				if strings.Contains(f, text) {
					return
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%q was never shown", text)
			}
		}
	}
	expect("list")
	shown("Alert ?[31me") // critical first
	keys <- "down"
	keys <- "r"
	expect("resolved d")
	expect("list")
	shown("your role does not allow this")
	b.changed <- struct{}{}
	expect("list")
	keys <- "home"
	keys <- "enter"
	expect("open e")
	shown("T1110.001")
	keys <- "q"
	for _, k := range []string{"/", "x", "y", "z", "enter"} {
		keys <- k
	}
	shown("No open alerts.")
	keys <- "q"
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
