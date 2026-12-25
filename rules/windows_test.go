package rules_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"time"

	"nazar/internal/detect"
	"nazar/internal/parse"
	"nazar/internal/sigma"
	"nazar/rules"
)

// Each Windows rule must recognise its example. The simulate package makes sure that no rule
// lacks both an example and a step in the simulated intrusion.
func TestWindowsRulesFire(t *testing.T) {
	t.Parallel()
	e, err := sigma.LoadFS(rules.Files)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("testdata/windows.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var c struct {
			Rule   string
			Events []json.RawMessage
		}
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
		d, fired := detect.New(e), false
		for i, line := range c.Events {
			ev, err := parse.Line("windows", string(line), now)
			if err != nil {
				t.Fatalf("%s: %v", c.Rule, err)
			}
			ev.Time = now.Add(time.Duration(i) * time.Second)
			for _, a := range d.Process(ev) {
				fired = fired || a.RuleID == c.Rule
			}
		}
		if !fired {
			t.Errorf("rule %s did not fire on its example", c.Rule)
		}
	}
}
