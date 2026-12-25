package sigma

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"yamori/internal/event"
)

// The index may only skip rules that would not have matched. Random rules and events with few
// distinct letters make matches common, and each answer is compared with asking every rule.
func TestIndexSkipsNoMatch(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(3, 4))
	pick := func(s ...string) string { return s[r.IntN(len(s))] }
	word := func(n int, letters ...string) string {
		var b strings.Builder
		for range n {
			b.WriteString(pick(letters...))
		}
		return b.String()
	}
	detection := func() string {
		var b strings.Builder
		for _, name := range []string{"sel_a", "sel_b", "sel_c"} {
			fmt.Fprintf(&b, "  %s:\n", name)
			for _, f := range []string{"x", "y"}[:1+r.IntN(2)] {
				fmt.Fprintf(&b, "    %s%s:\n", f, pick("", "|contains", "|contains|all", "|startswith", "|endswith", "|contains|cased", "|re", "|contains|windash", "|neq"))
				for range 1 + r.IntN(3) {
					fmt.Fprintf(&b, "      - '%s'\n", word(1+r.IntN(6), "a", "B", "b", "İ", "ş", "-", "1"))
				}
			}
		}
		if r.IntN(3) == 0 {
			fmt.Fprintf(&b, "  sel_d:\n    x: ['*%s?%s*', %d]\n", word(r.IntN(5), "a", "b"), word(r.IntN(5), "a", "b"), r.IntN(3)+1000)
		}
		if r.IntN(3) == 0 {
			fmt.Fprintf(&b, "  sel_k: ['%s', '%s']\n", word(r.IntN(3)+3, "a", "b"), word(5, "a", "B", "-"))
		}
		if r.IntN(3) == 0 {
			fmt.Fprintf(&b, "  sel_l: {'|all': ['%s', '%s']}\n", word(r.IntN(3)+2, "a", "b"), word(4, "a", "B"))
		}
		fmt.Fprintf(&b, "  condition: %s\n", pick("sel_a", "sel_a and sel_b", "sel_a or sel_b", "sel_a and not sel_b", "not sel_a", "1 of sel_*", "2 of sel_*", "all of sel_*", "sel_a and (sel_b or not sel_c)"))
		return b.String()
	}
	matched, asked := 0, 0
	for range 40 {
		rules := make([]*Rule, 100)
		for i := range rules {
			rules[i] = rule(t, detection())
			rules[i].ID = fmt.Sprint(i)
		}
		e, err := NewEngine(rules, nil)
		if err != nil {
			t.Fatal(err)
		}
		off := map[string]bool{"5": true, "6": true}
		e.Disable(off)
		for range 150 {
			value := func() any {
				s := word(r.IntN(12), "a", "b", "B", "İ", "Ş", "-", "1", "\xff")
				switch r.IntN(6) {
				case 0:
					return []any{s, word(5, "a", "b"), int64(1000)}
				case 1:
					return int64(1000 + r.IntN(3))
				case 2:
					return nil
				}
				return s
			}
			ev := &event.Event{Message: word(r.IntN(8), "a", "B"), Fields: map[string]any{"x": value()}}
			if r.IntN(4) > 0 {
				ev.Fields["y"] = value()
			}
			var want, got []string
			for _, x := range rules {
				if !off[x.ID] && x.Match(ev) {
					want = append(want, x.ID)
				}
			}
			for _, x := range e.Match(ev) {
				got = append(got, x.ID)
			}
			if !slices.Equal(got, want) {
				t.Fatalf("%q: got %v, want %v", ev.Fields, got, want)
			}
			matched, asked = matched+len(want), asked+len(rules)
		}
	}
	if share := float64(matched) / float64(asked); share < 0.05 || share > 0.95 {
		t.Errorf("only %d of %d matched, so this compares too little", matched, asked)
	}
}
