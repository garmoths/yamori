package main

import (
	"os"
	"regexp"
	"strconv"
	"testing"

	"yamori/internal/console"
)

// Every sentence of the terminal has a Turkish version with the same places to fill.
func TestTurkishSentences(t *testing.T) {
	p := console.Printer{Turkish: true}
	verb := regexp.MustCompile(`%(\[\d\])?[sd]`)
	same := func(en string) {
		tr := p.T(en)
		if a, b := verb.FindAllString(en, -1), verb.FindAllString(tr, -1); tr == en || len(a) != len(b) {
			t.Errorf("%q: %q", en, tr)
		}
	}
	same(console.Running)
	n := 0
	for _, f := range []string{"remote.go", "install.go", "survey.go", "watch.go", "main.go"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`\b(?:say|tr|p\.T)\(("(?:[^"\\]|\\.)*")`).FindAllStringSubmatch(string(src), -1) {
			s, err := strconv.Unquote(m[1])
			if err != nil {
				t.Fatal(err)
			}
			n++
			same(s)
		}
	}
	if n < 20 {
		t.Errorf("only %d sentences found", n)
	}
}
