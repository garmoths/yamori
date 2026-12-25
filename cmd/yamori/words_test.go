package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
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

// A token from a new, empty database opens nothing, so these commands need an existing one.
func TestAdministrationNeedsAnExistingDatabase(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nowhere")
	for name, f := range map[string]func([]string) error{"token add": tokenAdd, "audit verify": auditVerify, "user reset-mfa": userResetMFA} {
		if err := f([]string{"-data", dir}); err == nil || !strings.Contains(err.Error(), "-data") {
			t.Errorf("%s: %v", name, err)
		}
	}
	list := filepath.Join(t.TempDir(), "list.txt")
	if err := os.WriteFile(list, []byte("203.0.113.9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := threatImport([]string{"-data", dir, "-name", "x", list}); err == nil {
		t.Error("threat import made a database")
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("the directory was created")
	}
}
