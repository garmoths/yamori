package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// output runs a command and returns what it writes to standard output.
func output(t *testing.T, args ...string) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	text := make(chan string)
	go func() { b, _ := io.ReadAll(r); text <- string(b) }()
	err = run(args)
	os.Stdout = old
	w.Close()
	return <-text, err
}

func TestScan(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	extra := filepath.Dir(write("extra/a.yml", "title: Whoami\nid: extra-1\nlevel: medium\nlogsource: {product: windows, category: process_creation}\ndetection:\n  s: {Image|endswith: '\\whoami.exe'}\n  condition: s\n"))
	line := `{"winlog":{"channel":"Microsoft-Windows-Sysmon/Operational","event_id":1,"computer_name":"PC1","event_data":{"Image":"C:\\Windows\\System32\\whoami.exe"}}}` + "\n"
	log := write("events.json", line+"broken\n\n"+line)

	out, err := output(t, "scan", "-extra-rules", extra, "-format", "windows", "-json", log)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		File, Host, Level string
		RuleID            string `json:"rule_id"`
		Count             int
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v in %q", err, out)
	}
	if got.File != log || got.RuleID != "extra-1" || got.Host != "PC1" || got.Level != "medium" || got.Count != 2 {
		t.Errorf("%+v", got)
	}
	// Below a directory a file whose format cannot be recognized is left out unless it is named.
	write("notes.txt", "buy milk\n")
	if out, err := output(t, "scan", "-extra-rules", extra, "-format", "windows", dir); err != nil || !strings.Contains(out, "events.json") {
		t.Errorf("directory with a format: %q, %v", out, err)
	}
	if out, err := output(t, "scan", "-extra-rules", extra, dir); err != nil || !strings.Contains(out, "events.json") || strings.Contains(out, "notes.txt") {
		t.Errorf("directory without a format: %q, %v", out, err)
	}
	if out, err := output(t, "scan", "-extra-rules", extra, "-format", "windows", "-level", "high", log); err != nil || out != "" {
		t.Errorf("a medium finding was shown at level high: %q %v", out, err)
	}
	if out, err := output(t, "scan", "-extra-rules", extra, "-format", "windows", log); err != nil || !strings.Contains(out, "Whoami (2) PC1") {
		t.Errorf("%q %v", out, err)
	}

	bad := write("logs/bad.evtx", "not an event log")
	for _, args := range [][]string{{}, {"-level", "huge", log}, {"-format", "x", log}, {filepath.Join(dir, "missing")}, {bad}, {"-extra-rules", bad, log}} {
		if _, err := output(t, append([]string{"scan"}, args...)...); err == nil {
			t.Errorf("scan %v succeeded", args)
		}
	}
	if err := run([]string{"rules", "check", "typo"}); err == nil {
		t.Error("rules check accepted an argument that it ignores")
	}
}
