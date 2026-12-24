package parse

import (
	"errors"
	"strings"
	"testing"
	"time"

	"nazar/internal/event"
)

var now = time.Date(2026, 12, 24, 22, 0, 0, 0, time.UTC)

func mustParse(t *testing.T, format, line string) *event.Event {
	t.Helper()
	ev, err := Line(format, line, now)
	if err != nil {
		t.Fatalf("parse %q: %v", line, err)
	}
	return ev
}

func wantFields(t *testing.T, ev *event.Event, want map[string]any) {
	t.Helper()
	for k, v := range want {
		if ev.Fields[k] != v {
			t.Errorf("%s = %#v, want %#v", k, ev.Fields[k], v)
		}
	}
}

func TestSSH(t *testing.T) {
	ev := mustParse(t, "syslog", "Dec 24 21:58:01 web1 sshd[812]: Failed password for invalid user admin from 203.0.113.9 port 4242 ssh2")
	wantFields(t, ev, map[string]any{"user": "admin", "src_ip": "203.0.113.9", "src_port": int64(4242),
		"outcome": "failure", "user_exists": false, "pid": int64(812)})
	if ev.Host != "web1" || ev.Source.Service != "sshd" || !ev.Time.Equal(time.Date(2026, 12, 24, 21, 58, 1, 0, time.UTC)) {
		t.Errorf("bad envelope: %+v", ev)
	}
	ev = mustParse(t, "syslog", "Dec 24 21:58:01 web1 sshd-session[9]: Accepted publickey for deploy from 2001:db8::1 port 22 ssh2: ED25519 SHA256:abc")
	wantFields(t, ev, map[string]any{"user": "deploy", "src_ip": "2001:db8::1", "outcome": "success", "auth_method": "publickey"})
}

func TestSSHUsernameCannotSpoofSourceIP(t *testing.T) {
	ev := mustParse(t, "syslog", "Dec 24 21:58:01 web1 sshd[1]: Failed password for invalid user x from 8.8.8.8 port 1 ssh2 from 203.0.113.9 port 4242 ssh2")
	wantFields(t, ev, map[string]any{"src_ip": "203.0.113.9", "user": "x from 8.8.8.8 port 1 ssh2"})
}

func TestSudo(t *testing.T) {
	ev := mustParse(t, "syslog", "Dec 24 21:58:01 web1 sudo:  bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/cat /etc/shadow")
	wantFields(t, ev, map[string]any{"user": "bob", "target_user": "root", "CommandLine": "/bin/cat /etc/shadow", "outcome": "success"})
	ev = mustParse(t, "syslog", "Dec 24 21:58:01 web1 sudo:  eve : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh")
	wantFields(t, ev, map[string]any{"user": "eve", "outcome": "failure", "reason": "user NOT in sudoers"})
}

func TestRFC5424(t *testing.T) {
	ev := mustParse(t, "syslog", `<38>1 2026-12-24T21:00:00.5Z db1 sshd 77 - [x@1 a="b\]c"] Invalid user test from 198.51.100.7 port 9`)
	wantFields(t, ev, map[string]any{"facility": int64(4), "severity": int64(6), "user": "test", "src_ip": "198.51.100.7"})
}

func TestYearRollover(t *testing.T) {
	jan := time.Date(2027, 1, 1, 0, 5, 0, 0, time.UTC)
	ev, err := Line("syslog", "Dec 31 23:59:00 h app: x", jan)
	if err != nil || ev.Time.Year() != 2026 {
		t.Fatalf("got %v %v, want year 2026", ev, err)
	}
	leap := time.Date(2028, 2, 29, 12, 0, 0, 0, time.UTC)
	ev, err = Line("syslog", "Feb 29 11:00:00 h app: x", leap)
	if err != nil || ev.Time.Day() != 29 || ev.Time.Month() != time.February {
		t.Fatalf("leap day: %v %v", ev, err)
	}
}

func TestNginx(t *testing.T) {
	ev := mustParse(t, "nginx", `203.0.113.9 - - [24/Dec/2026:21:00:00 +0300] "GET /p?id=1%2527%2520OR%25201=1 HTTP/1.1" 200 12 "-" "sqlmap/1.8"`)
	wantFields(t, ev, map[string]any{"cs-method": "GET", "cs-uri-stem": "/p", "sc-status": int64(200),
		"cs-user-agent": "sqlmap/1.8", "cs-uri-decoded": "/p?id=1' OR 1=1"})
	if ev.Time.Hour() != 18 {
		t.Errorf("time not converted to UTC: %v", ev.Time)
	}
	ev = mustParse(t, "nginx", `203.0.113.9 - - [24/Dec/2026:21:00:00 +0000] "\x16\x03\x01" 400 0 "-" "-"`)
	wantFields(t, ev, map[string]any{"malformed_request": `\x16\x03\x01`})
}

func TestJSON(t *testing.T) {
	ev := mustParse(t, "json", `{"@timestamp":"2026-12-24T10:00:00Z","logsource":{"product":"windows","category":"process_creation"},"Computer":"pc1","proc":{"id":9007199254740993,"tags":["a","b"]},"Image":"C:\\x.exe"}`)
	wantFields(t, ev, map[string]any{"proc.id": int64(9007199254740993), "Image": `C:\x.exe`})
	if ev.Host != "pc1" || ev.Source.Category != "process_creation" || ev.Time.Hour() != 10 {
		t.Errorf("bad envelope: %+v", ev)
	}
}

func TestFutureTimestampIsClamped(t *testing.T) {
	ev := mustParse(t, "json", `{"time":"2999-01-01T00:00:00Z"}`)
	if !ev.Time.Equal(now) || ev.Fields["original_time"] != "2999-01-01T00:00:00Z" {
		t.Errorf("time = %v, fields = %v", ev.Time, ev.Fields)
	}
}

func TestRejects(t *testing.T) {
	deep := strings.Repeat(`{"a":`, 40) + "1" + strings.Repeat("}", 40)
	for _, c := range []struct {
		format, line string
		want         error
	}{
		{"json", "", ErrEmpty}, {"json", "null", ErrFormat}, {"json", "[1]", ErrFormat}, {"json", `{} {}`, ErrFormat},
		{"json", deep, event.ErrTooDeep}, {"json", strings.Repeat("x", MaxLine+1), ErrTooLong},
		{"syslog", "garbage", ErrFormat}, {"syslog", "<999>Dec 24 21:58:01 h a: x", ErrFormat}, {"nginx", "garbage", ErrFormat},
	} {
		if _, err := Line(c.format, c.line, now); !errors.Is(err, c.want) {
			t.Errorf("%s %.30q: err = %v, want %v", c.format, c.line, err, c.want)
		}
	}
}

func FuzzLine(f *testing.F) {
	f.Add("syslog", "Dec 24 21:58:01 web1 sshd[812]: Failed password for root from 1.2.3.4 port 1 ssh2")
	f.Add("nginx", `1.1.1.1 - - [24/Dec/2026:21:00:00 +0300] "GET /%25 HTTP/1.1" 200 12 "-" "x"`)
	f.Add("json", `{"a":{"b":[1,{"c":null}]}}`)
	f.Fuzz(func(t *testing.T, format, line string) {
		ev, err := Line(format, line, now)
		if err == nil && (ev.ID == "" || ev.Fields == nil || ev.Time.IsZero()) {
			t.Fatalf("accepted event is incomplete: %+v", ev)
		}
	})
}
