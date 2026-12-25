package logs

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const (
	access = `203.0.113.9 - - [24/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "x"`
	old    = `Dec 24 10:00:00 web1 sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2`
	modern = `2026-12-24T10:00:00.123456+03:00 web1 sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2`
	audit  = `type=SYSCALL msg=audit(1766570400.123:456): arch=c000003e syscall=59 success=yes exe="/usr/bin/id"`
)

func TestGuess(t *testing.T) {
	for _, c := range []struct {
		want  string
		lines []string
	}{
		{"nginx", []string{access, access}}, {"syslog", []string{old}}, {"syslog", []string{modern, "", modern}}, {"auditd", []string{audit}},
		{"journald", []string{`{"__REALTIME_TIMESTAMP":"1","MESSAGE":"x"}`}}, {"cloudtrail", []string{`{"eventSource":"iam","eventName":"x"}`}},
		{"windows", []string{`{"winlog":{"event_id":1}}`}}, {"json", []string{`{"a":1}`}},
		{"", []string{"hello world"}}, {"", nil}, {"", []string{access, "x", "y"}}, {"", []string{"{broken"}},
	} {
		if got := Guess(c.lines); got != c.want {
			t.Errorf("Guess(%q) = %q, want %q", c.lines, got, c.want)
		}
	}
}

func put(t *testing.T, root, name, text string) string {
	t.Helper()
	p := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFind(t *testing.T) {
	root := t.TempDir()
	put(t, root, "var/log/auth.log", modern+"\n")
	put(t, root, "var/log/nginx/access.log", access+"\n")
	put(t, root, "var/log/nginx/access.log.1", access+"\n")
	put(t, root, "var/log/nginx/error.log", "x\n")
	put(t, root, "var/www/vhosts/system/a.example/logs/access_ssl_log", "")
	put(t, root, "var/log/apache2/other_vhosts_access.log", "a.example:80 "+access+"\n")
	put(t, root, "var/log/httpd/access_log", "not a known format\n")
	if got, want := Find(root), []Source{{"syslog", "/var/log/auth.log"}, {"nginx", "/var/log/nginx/*access*log"}, {"nginx", "/var/log/apache2/*access*log"}, {"nginx", "/var/www/vhosts/system/*/logs/*access*log"}}; !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
	if got := Files(filepath.Join(root, "var/log/nginx/*")); !slices.Equal(got, []string{filepath.Join(root, "var/log/nginx/access.log")}) {
		t.Errorf("%v", got)
	}
	put(t, root, "run/systemd/journal/socket", "")
	if got := Find(root); got[0] != (Source{Format: "journald"}) || slices.ContainsFunc(got, func(s Source) bool { return s.Format == "syslog" }) {
		t.Errorf("with a journal: %v", got)
	}
}

func TestParseAndGzip(t *testing.T) {
	for in, want := range map[string]Source{"journal": {"journald", ""}, "nginx=/a=b": {"nginx", "/a=b"}, "/x=y": {"", "/x=y"}, "odd=/x": {"", "odd=/x"}} {
		if got := Parse(in); got != want {
			t.Errorf("Parse(%q) = %+v", in, got)
		}
		if s := Parse(in); s.Format != "" && Parse(s.String()) != s {
			t.Errorf("%q does not survive", in)
		}
	}
	p := filepath.Join(t.TempDir(), "a.log.2.gz")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	gz.Write([]byte(old + "\n"))
	gz.Close()
	f.Close()
	if got := GuessFile(p); got != "syslog" {
		t.Errorf("%q", got)
	}
}
