package simulate_test

import (
	"math/rand/v2"
	"os"
	"strings"
	"testing"
	"time"

	"yamori/internal/detect"
	"yamori/internal/event"
	"yamori/internal/parse"
	"yamori/internal/sigma"
	"yamori/internal/simulate"
	"yamori/rules"
)

func detector(t testing.TB) *detect.Detector {
	e, err := sigma.LoadFS(rules.Files)
	if err != nil {
		t.Fatal(err)
	}
	return detect.New(e)
}

func event1(t testing.TB, l simulate.Line, now time.Time) *event.Event {
	ev, err := parse.Line(l.Format, l.Text, now)
	if err != nil {
		t.Fatalf("simulator wrote a line its parser rejects: %q: %v", l.Text, err)
	}
	return ev
}

// Every bundled rule that can alert must fire on the simulated intrusion, unless it has an
// example of its own, which the test in the rules package checks. The rules about Yamori itself
// and about threat lists need the server: see the api package. Those about web logins have a test
// in the rules package.
func TestAttackCoversEveryRule(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 22, 0, 0, 0, time.UTC)
	raw, err := os.ReadFile("../../rules/testdata/windows.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	example := func(id string) bool { return strings.Contains(string(raw), `{"rule": "`+id+`"`) }
	for seed := range uint64(20) {
		d := detector(t)
		fired := map[string]bool{}
		for _, l := range simulate.Attack(rand.New(rand.NewPCG(seed, 1)), now) {
			for _, a := range d.Process(event1(t, l, now)) {
				fired[a.Title] = true
			}
		}
		e := d.Engine()
		for _, r := range e.Rules {
			if r.LogSource.Product != "yamori" && r.Name != "threat_indicator" && r.Name != "login_new_network" && !e.Silent(r.ID) && !fired[r.Title] && !example(r.ID) {
				t.Errorf("seed %d: rule %q did not fire", seed, r.Title)
			}
		}
		for _, c := range e.Correlations {
			if c.Source != "yamori/self.yml" && c.Source != "web/login.yml" && !fired[c.Title] && !example(c.ID) {
				t.Errorf("seed %d: correlation %q did not fire", seed, c.Title)
			}
		}
	}
}

func TestAttackEndsOnTime(t *testing.T) {
	t.Parallel()
	end := time.Now()
	lines := simulate.Attack(rand.New(rand.NewPCG(1, 1)), end)
	if got := lines[len(lines)-1].At; !got.Equal(end) {
		t.Errorf("last step is %v off", end.Sub(got))
	}
}

func TestBenignTrafficIsQuiet(t *testing.T) {
	t.Parallel()
	d := detector(t)
	r := rand.New(rand.NewPCG(7, 7))
	now := time.Date(2026, 12, 24, 22, 0, 0, 0, time.UTC)
	const n = 100_000
	at := now.Add(-24 * time.Hour)
	for range n {
		at = at.Add(24 * time.Hour / n)
		for _, a := range d.Process(event1(t, simulate.Benign(r, at), now)) {
			t.Fatalf("false positive: %s on %v", a.Title, a.Entity)
		}
	}
}

func BenchmarkParseAndDetect(b *testing.B) {
	d := detector(b)
	r := rand.New(rand.NewPCG(1, 1))
	now := time.Now()
	lines := make([]simulate.Line, 10_000)
	for i := range lines {
		lines[i] = simulate.Benign(r, now)
	}
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		l := lines[i%len(lines)]
		ev, _ := parse.Line(l.Format, l.Text, now)
		d.Process(ev)
		i++
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "events/s")
}
