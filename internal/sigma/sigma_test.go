package sigma

import (
	"archive/zip"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"yamori/internal/event"
)

func rule(t *testing.T, detection string) *Rule {
	t.Helper()
	r, err := Parse([]byte("title: t\nid: x\ndetection:\n" + detection))
	if err != nil {
		t.Fatalf("compile: %v\n%s", err, detection)
	}
	return r
}

func ev(kv ...any) *event.Event {
	f := map[string]any{}
	for i := 0; i < len(kv); i += 2 {
		f[kv[i].(string)] = kv[i+1]
	}
	return &event.Event{Fields: f, Message: "raw message text"}
}

func TestFieldMatching(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString([]byte("xxIEX (New-Object)"))
	for _, c := range []struct {
		name, sel string
		ev        *event.Event
		want      bool
	}{
		{"exact ignores case", `{Image: 'C:\Cmd.exe'}`, ev("Image", `c:\cmd.EXE`), true},
		{"exact is not substring", `{a: foo}`, ev("a", "foobar"), false},
		{"number vs int", `{sc: 404}`, ev("sc", int64(404)), true},
		{"wildcard", `{a: 'f*r?z'}`, ev("a", "fooo-r1z"), true},
		{"wildcard miss", `{a: 'f*r?z'}`, ev("a", "fooo-rz"), false},
		{"overlap is not reused", `{a: 'ab*ba'}`, ev("a", "aba"), false},
		{"escaped star", `{a: 'x\*y'}`, ev("a", "xzy"), false},
		{"escaped star literal", `{a: 'x\*y'}`, ev("a", "x*y"), true},
		{"endswith backslash path", `{a|endswith: '\cmd.exe'}`, ev("a", `C:\cmd.exe`), true},
		{"contains trailing backslash", `{a|contains: '\Temp\'}`, ev("a", `C:\Temp\x`), true},
		{"startswith", `{a|startswith: 'C:'}`, ev("a", `D:\C:`), false},
		{"list is or", `{a: [x, y]}`, ev("a", "y"), true},
		{"contains all", `{a|contains|all: [x, y]}`, ev("a", "x alone"), false},
		{"contains all hit", `{a|contains|all: [x, y]}`, ev("a", "y and x"), true},
		{"cased", `{a|cased: Foo}`, ev("a", "foo"), false},
		{"regex", `{a|re: '^\d{3}$'}`, ev("a", int64(123)), true},
		{"regex flag", `{a|re|i: '^ABC$'}`, ev("a", "abc"), true},
		{"cidr", `{ip|cidr: 10.0.0.0/8}`, ev("ip", "10.2.3.4"), true},
		{"cidr v4 in v6", `{ip|cidr: 10.0.0.0/8}`, ev("ip", "::ffff:10.2.3.4"), true},
		{"cidr miss", `{ip|cidr: 10.0.0.0/8}`, ev("ip", "not-an-ip"), false},
		{"gte", `{n|gte: 500}`, ev("n", int64(500)), true},
		{"lt string number", `{n|lt: 5}`, ev("n", "4"), true},
		{"lt non number", `{n|lt: 5}`, ev("n", "abc"), false},
		{"null on missing", `{a: null}`, ev("b", "x"), true},
		{"null on present", `{a: null}`, ev("a", "x"), false},
		{"empty string is not missing", `{a: ''}`, ev("b", "x"), false},
		{"exists false", `{a|exists: false}`, ev("a", "x"), false},
		{"fieldref", `{a|fieldref: b}`, ev("a", "X", "b", "x"), true},
		{"neq", `{a|neq: x}`, ev("a", "y"), true},
		{"windash", `{a|windash|contains: ' -enc'}`, ev("a", "ps /enc 1"), true},
		{"windash all", `{a|windash|contains|all: [' -enc', ' -nop']}`, ev("a", "ps /enc 1 -nop"), true},
		{"windash all miss", `{a|windash|contains|all: [' -enc', ' -nop']}`, ev("a", "ps /enc 1"), false},
		{"base64offset", `{a|base64offset|contains: 'IEX (New'}`, ev("a", "ps "+enc), true},
		{"array element", `{tags: b}`, ev("tags", []any{"a", "b"}), true},
		{"array all", `{tags|all: [a, b]}`, ev("tags", []any{"b", "a"}), true},
		{"fields are and", `{a: 1, b: 2}`, ev("a", "1", "b", "3"), false},
		{"list of maps is or", `[{a: 1}, {b: 3}]`, ev("a", "9", "b", "3"), true},
		{"keyword in message", `['MESSAGE text']`, ev(), true},
		{"keyword in field", `[evil]`, ev("x", "an EVIL value"), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := rule(t, "  s: "+c.sel+"\n  condition: s\n").Match(c.ev); got != c.want {
				t.Errorf("match = %v, want %v", got, c.want)
			}
		})
	}
}

func TestBase64OffsetEveryAlignment(t *testing.T) {
	r := rule(t, "  s: {a|base64offset|contains: 'secret-token'}\n  condition: s\n")
	for pre := range 6 {
		for post := range 6 {
			s := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("#", pre) + "secret-token" + strings.Repeat("~", post)))
			if !r.Match(ev("a", s)) {
				t.Errorf("missed with %d bytes before and %d after", pre, post)
			}
		}
	}
}

func TestConditions(t *testing.T) {
	const sels = "  a: {f: 1}\n  b: {g: 1}\n  sel_x: {x: 1}\n  sel_y: {y: 1}\n  _hidden: {h: 1}\n  condition: "
	for _, c := range []struct {
		cond string
		ev   *event.Event
		want bool
	}{
		{"a or b and sel_x", ev("f", "1"), true}, // and binds tighter than or
		{"(a or b) and sel_x", ev("f", "1"), false},
		{"not a and b", ev("g", "1"), true},
		{"not (a and b)", ev("g", "1"), true},
		{"a and not 1 of sel_*", ev("f", "1", "y", "1"), false},
		{"all of sel_*", ev("x", "1", "y", "1"), true},
		{"2 of them", ev("f", "1", "y", "1"), true},
		{"1 of them", ev("h", "1"), false}, // names starting with _ are excluded
		{"NOT a AND b", ev("g", "1"), true},
	} {
		if got := rule(t, sels+c.cond+"\n").Match(c.ev); got != c.want {
			t.Errorf("%q = %v, want %v", c.cond, got, c.want)
		}
	}
}

func TestInvalidRulesAreRejected(t *testing.T) {
	for name, d := range map[string]string{
		"unknown modifier":  "  s: {a|bogus: 1}\n  condition: s",
		"unknown selection": "  s: {a: 1}\n  condition: s and t",
		"unbalanced":        "  s: {a: 1}\n  condition: (s",
		"trailing token":    "  s: {a: 1}\n  condition: s s",
		"dangling operator": "  s: {a: 1}\n  condition: s and",
		"empty selection":   "  s: {}\n  condition: s",
		"bad regex":         "  s: {a|re: '('}\n  condition: s",
		"bad cidr":          "  s: {a|cidr: nope}\n  condition: s",
		"no condition":      "  s: {a: 1}",
		"too deep":          "  s: {a: 1}\n  condition: '" + strings.Repeat("(", 100) + "s" + strings.Repeat(")", 100) + "'",
		"conflicting ops":   "  s: {a|re|cidr: x}\n  condition: s",
		"repeated modifier": "  s: {a|base64offset|base64offset: abcd}\n  condition: s",
		"quantifier high":   "  s: {a: 1}\n  condition: 3 of them",
	} {
		if _, err := Parse([]byte("title: t\nid: x\ndetection:\n" + d + "\n")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEngineRoutingAndLoading(t *testing.T) {
	const tail = "\ndetection: {s: {a: 1}, condition: s}\n"
	fsys := fstest.MapFS{
		"a.yml": {Data: []byte("title: linux\nid: r1\nname: base\nlogsource: {product: linux}" + tail +
			"---\ntitle: sshd\nid: r2\nlogsource: {product: Linux, service: sshd}" + tail)},
		"sub/b.yaml": {Data: []byte("title: win\nid: r3\nlogsource: {product: windows}" + tail)},
		"sub/c.yml":  {Data: []byte("title: many\nid: c1\ncorrelation: {type: event_count, rules: [base], group-by: [ip], timespan: 5m, condition: {gte: 5}}\n")},
		"README.md":  {Data: []byte("ignored")},
	}
	e, err := LoadFS(fsys)
	if err != nil {
		t.Fatal(err)
	}
	x := ev("a", "1")
	x.Source = event.LogSource{Product: "linux", Service: "sshd"}
	got := map[string]int{}
	for _, r := range e.Match(x) {
		got[r.ID]++
	}
	if len(got) != 2 || got["r1"] != 1 || got["r2"] != 1 {
		t.Errorf("matched %v, want r1 and r2 once each", got)
	}
	if n := e.Match(ev("a", "1")); len(n) != 0 {
		t.Errorf("event without log source matched %d scoped rules", len(n))
	}
	if ids := e.Correlations[0].RuleIDs; len(ids) != 1 || ids[0] != "r1" {
		t.Errorf("reference not resolved: %v", ids)
	}
	fsys["dup.yml"] = &fstest.MapFile{Data: []byte("title: dup\nid: r1" + tail)}
	if _, err := LoadFS(fsys); err == nil {
		t.Error("duplicate id accepted")
	}
}

func TestCorrelationReferences(t *testing.T) {
	const base = "title: b\nid: b\ndetection: {s: {a: 1}, condition: s}\n---\n"
	cor := func(id, refs, extra string) string {
		return "title: " + id + "\nid: " + id + "\ncorrelation: {type: temporal, rules: [" + refs + "], timespan: 5m" + extra + "}\n---\n"
	}
	load := func(s string) (*Engine, error) { return LoadFS(fstest.MapFS{"r.yml": {Data: []byte(s)}}) }

	// c1 is declared first but depends on c2, so it must be evaluated after it.
	e, err := load(base + cor("c1", "c2, b", "") + "title: c2\nid: c2\ncorrelation: {type: event_count, rules: [b], timespan: 5m, condition: {gte: 2}, generate: true}\n")
	if err != nil {
		t.Fatal(err)
	}
	if e.Correlations[0].ID != "c2" || e.Correlations[1].ID != "c1" {
		t.Error("correlations are not in dependency order")
	}
	if e.Silent("b") || e.Silent("c2") {
		t.Error("generate: true or a referenced correlation was silenced")
	}
	if e, err = load(base + cor("c1", "b, b", "")); err != nil || !e.Silent("b") {
		t.Errorf("a building block must be silent by default: %v", err)
	}
	if _, err := load(base + cor("c1", "c2, b", "") + cor("c2", "c1, b", "")); err == nil {
		t.Error("reference cycle accepted")
	}
	if _, err := load(base + cor("c1", "ghost, b", "")); err == nil {
		t.Error("dangling reference accepted")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte("title: t\nid: x\ndetection:\n  s: {a|contains|all: [b, 'c*?']}\n  condition: 1 of s* and not s\n"))
	f.Add([]byte("title: t\nid: x\ndetection:\n  s: [k, {a|windash|base64offset: 'abcd'}]\n  condition: s\n"))
	e := ev("a", "b c", "n", int64(4))
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := Parse(b); err == nil {
			r.Match(e)
		}
	})
}

func TestAllKeywords(t *testing.T) {
	t.Parallel()
	r, err := Parse([]byte("title: t\nid: a\nlogsource: {product: linux}\ndetection:\n  k:\n    '|all':\n      - alpha\n      - 'be?a'\n  condition: k\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		msg  string
		args []any
		want bool
	}{{"beta then ALPHA", nil, true}, {"alpha", nil, false}, {"alpha", []any{"x", "BETA"}, true}} {
		if got := r.Match(&event.Event{Message: c.msg, Fields: map[string]any{"args": c.args}}); got != c.want {
			t.Errorf("%q %v: %v", c.msg, c.args, got)
		}
	}
	for _, s := range []string{"'': x", "'|contains': x", "'|all': [{a: b}]", "'|all': ['']"} {
		if _, err := Parse([]byte("title: t\nid: a\ndetection:\n  k: {" + s + "}\n  condition: k\n")); err == nil {
			t.Errorf("%s accepted", s)
		}
	}
}

func TestRegistryEventCoversEveryChange(t *testing.T) {
	t.Parallel()
	var rules []*Rule
	for i, src := range []string{"{product: windows, category: registry_event}", "{product: windows, category: registry_set}", "{product: windows, category: registry_add}", "{product: windows}"} {
		r, err := Parse(fmt.Appendf(nil, "title: t\nid: r%d\nlogsource: %s\ndetection:\n  s: {a: b}\n  condition: s\n", i, src))
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, r)
	}
	e, err := NewEngine(rules, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, r := range e.Match(&event.Event{Source: event.LogSource{Product: "windows", Service: "sysmon", Category: "registry_set"}, Fields: map[string]any{"a": "b"}}) {
		got[r.ID]++
	}
	if len(got) != 3 || got["r0"] != 1 || got["r1"] != 1 || got["r3"] != 1 {
		t.Errorf("%v", got)
	}
}

func TestReadExtra(t *testing.T) {
	t.Parallel()
	rule := func(id string) string {
		return "title: t\nid: " + id + "\nlogsource: {product: linux}\ndetection:\n  s: {a: b}\n  condition: s\n"
	}
	cor := func(id, ref string) string {
		return "title: t\nid: " + id + "\ncorrelation:\n  type: event_count\n  rules: [" + ref + "]\n  group-by: [a]\n  timespan: 1m\n  condition: {gte: 2}\n"
	}
	files := map[string]string{"a/new.yml": rule("new"), "a/same.yml": rule("mine"), "broken.yml": "title: [", "c1.yml": cor("c1", "new"), "c2.yml": cor("c2", "gone"), "c3.yml": cor("c3", "c2"), "README.md": "x"}
	dir, file := t.TempDir(), filepath.Join(t.TempDir(), "rules.zip")
	out, err := os.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	z := zip.NewWriter(out)
	for name, text := range files {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(text))
		os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(z.Close(), out.Close()); err != nil {
		t.Fatal(err)
	}
	base, err := ParseAll("own", strings.NewReader(rule("mine")))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, file} {
		set, skipped, err := ReadExtra(base, p, nil)
		if err != nil {
			t.Fatal(err)
		}
		if ids := set.IDs(); len(ids) != 3 || !slices.Contains(ids, "new") || !slices.Contains(ids, "c1") || len(skipped) != 4 {
			t.Errorf("%s: %v, skipped %v", p, ids, skipped)
		}
		if _, err := NewEngine(set.Rules, set.Correlations); err != nil {
			t.Error(err)
		}
	}
	if len(base.IDs()) != 1 {
		t.Error("the original set was changed")
	}
	if _, _, err := ReadExtra(base, t.TempDir(), nil); err == nil {
		t.Error("an empty directory was accepted")
	}
}

func TestTacticNames(t *testing.T) {
	t.Parallel()
	r, err := Parse([]byte("title: t\nid: a\ntags: [attack.defense-impairment, attack.stealth, attack.T1110.001, attack.command-and-control, cve.2021-34527]\ndetection:\n  s: {a: b}\n  condition: s\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"attack.defense_evasion", "attack.t1110.001", "attack.command_and_control", "cve.2021-34527"}; !slices.Equal(r.Tags, want) {
		t.Errorf("%v", r.Tags)
	}
}

func TestYAMLAlias(t *testing.T) {
	e, err := LoadFS(fstest.MapFS{"r.yml": {Data: []byte("title: A\nid: a\ndetection:\n  one:\n    x: &list [p, q]\n  two:\n    y: *list\n  condition: two\n")}})
	if err != nil {
		t.Fatal(err)
	}
	if got := e.Match(&event.Event{Fields: map[string]any{"y": "q"}}); len(got) != 1 {
		t.Errorf("%d matches, want 1", len(got))
	}
}
