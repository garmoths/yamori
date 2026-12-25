package parse

import (
	"errors"
	"strings"
	"testing"
	"time"

	"yamori/internal/event"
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
		{"journald", "garbage", ErrFormat}, {"journald", `{"MESSAGE":"no time"}`, ErrFormat}, {"auditd", "garbage", ErrFormat}, {"cloudtrail", `{"Records":[]}`, ErrFormat},
	} {
		if _, err := Line(c.format, c.line, now); !errors.Is(err, c.want) {
			t.Errorf("%s %.30q: err = %v, want %v", c.format, c.line, err, c.want)
		}
	}
}

func TestJournald(t *testing.T) {
	entry := func(exe, msg string) string {
		return `{"__REALTIME_TIMESTAMP":"1798149481123456","_HOSTNAME":"web1","SYSLOG_IDENTIFIER":"sshd","_EXE":"` + exe + `","_PID":"812","_UID":"0","PRIORITY":"6","MESSAGE":` + msg + `}`
	}
	const accepted = `"Accepted password for root from 1.2.3.4 port 5 ssh2"`
	for _, exe := range []string{"/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/sbin/sshd (deleted)", ""} {
		ev := mustParse(t, "journald", entry(exe, accepted))
		wantFields(t, ev, map[string]any{"user": "root", "src_ip": "1.2.3.4", "outcome": "success", "pid": int64(812), "claimed_process": nil})
		if ev.Host != "web1" || ev.Source.Service != "sshd" || ev.Time.UnixMicro() != 1798149481123456 {
			t.Errorf("%q: envelope %+v", exe, ev)
		}
	}
	// What "logger -t sshd" and a program named sshd in a user's directory look like.
	for _, exe := range []string{"/usr/bin/logger", "/tmp/sshd", "/usr/../tmp/sshd", "/usr/bin/python3.13"} {
		ev := mustParse(t, "journald", entry(exe, accepted))
		wantFields(t, ev, map[string]any{"claimed_process": "sshd", "user": nil, "outcome": nil})
		if ev.Source.Service == "sshd" {
			t.Errorf("%s was believed to be sshd", exe)
		}
	}
	if ev := mustParse(t, "journald", entry("/usr/sbin/sshd", "[104,105,255]")); ev.Message != "hi\uFFFD" {
		t.Errorf("binary message = %q", ev.Message)
	}
}

func TestAuditd(t *testing.T) {
	ev := mustParse(t, "auditd", `node=web1 type=EXECVE msg=audit(1798149481.123:456): argc=3 a0="cat" a1="1234" a2=2F746D702F612062`)
	wantFields(t, ev, map[string]any{"type": "EXECVE", "audit_id": "456", "a1": "1234", "a2": "/tmp/a b", "CommandLine": "cat 1234 /tmp/a b"})
	if ev.Host != "web1" || ev.Time.UnixMilli() != 1798149481123 || ev.Source.Service != "auditd" {
		t.Errorf("envelope: %+v", ev)
	}
	// System call arguments are numbers in hex, not text.
	ev = mustParse(t, "auditd", "type=SYSCALL msg=audit(1798149481.123:456): arch=c000003e syscall=59 success=yes a0=7466 comm=\"cat\" exe=\"/usr/bin/cat\" key=(null)\x1dARCH=x86_64 AUID=\"ayse\" UID=\"root\"")
	wantFields(t, ev, map[string]any{"a0": "7466", "exe": "/usr/bin/cat", "user": "ayse", "UID": "root", "outcome": "success"})
	ev = mustParse(t, "auditd", `type=USER_LOGIN msg=audit(1798149481.123:457): pid=1 uid=0 msg='op=login acct="root" exe="/usr/sbin/sshd" hostname=? addr=1.2.3.4 terminal=ssh res=failed'`)
	wantFields(t, ev, map[string]any{"user": "root", "src_ip": "1.2.3.4", "outcome": "failure", "op": "login"})
	// Program supplied text cannot replace what the kernel wrote.
	ev = mustParse(t, "auditd", `type=USER_CMD msg=audit(1798149481.123:458): uid=1000 msg='uid=0 type=X res=success'`)
	wantFields(t, ev, map[string]any{"uid": "1000", "type": "USER_CMD"})
}

func TestCloudTrail(t *testing.T) {
	ev := mustParse(t, "cloudtrail", `{"eventTime":"2026-12-24T21:58:01Z","eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin","sourceIPAddress":"1.2.3.4","recipientAccountId":"111122223333","userIdentity":{"type":"IAMUser","userName":"ayse"},"responseElements":{"ConsoleLogin":"Failure"}}`)
	wantFields(t, ev, map[string]any{"user": "ayse", "src_ip": "1.2.3.4", "outcome": "failure", "action": "ConsoleLogin"})
	if ev.Host != "aws:111122223333" || ev.Source.Product != "aws" || ev.Message != "ConsoleLogin by ayse from 1.2.3.4 failed" {
		t.Errorf("envelope: %+v", ev)
	}
	ev = mustParse(t, "cloudtrail", `{"eventTime":"2026-12-24T21:58:01Z","eventSource":"s3.amazonaws.com","eventName":"GetObject","sourceIPAddress":"config.amazonaws.com","userIdentity":{"type":"AWSService"}}`)
	wantFields(t, ev, map[string]any{"src_ip": nil, "outcome": "success"})
}

func FuzzLine(f *testing.F) {
	f.Add("journald", `{"__REALTIME_TIMESTAMP":"1798149481123456","SYSLOG_IDENTIFIER":"sudo","_EXE":"/usr/bin/sudo","MESSAGE":[104,105]}`)
	f.Add("auditd", `node=h type=USER_CMD msg=audit(1798149481.123:458): uid=1000 msg='cmd=2F62696E res=success'`)
	f.Add("auditd", `type=EXECVE msg=audit(1798149481.123:456): argc=2 a0="cat" a1=2F746D70`)
	f.Add("cloudtrail", `{"eventTime":"2026-12-24T21:58:01Z","eventSource":"iam.amazonaws.com","eventName":"X"}`)
	f.Add("syslog", "Dec 24 21:58:01 web1 sshd[812]: Failed password for root from 1.2.3.4 port 1 ssh2")
	f.Add("nginx", `1.1.1.1 - - [24/Dec/2026:21:00:00 +0300] "GET /%25 HTTP/1.1" 200 12 "-" "x"`)
	f.Add("json", `{"a":{"b":[1,{"c":null}]}}`)
	f.Add("windows", `{"winlog":{"channel":"Security","event_id":4688,"computer_name":"PC1","event_data":{"NewProcessName":"C:\\y.exe","IpAddress":"::ffff:1.2.3.4"}}}`)
	f.Add("windows", `{"Event":{"System":{"EventID":{"#text":12,"#attributes":{"Qualifiers":0}},"Channel":"Microsoft-Windows-Sysmon/Operational"},"UserData":{"X":{"EventType":"DeleteKey"}}}}`)
	f.Add("windows", `{"EventTime":"2026-12-24 10:00:00","Hostname":"PC1","Channel":"System","EventID":"7045","List":[1,"ş"]}`)
	f.Fuzz(func(t *testing.T, format, line string) {
		ev, err := Line(format, line, now)
		if err == nil && (ev.ID == "" || ev.Fields == nil || ev.Time.IsZero()) {
			t.Fatalf("accepted event is incomplete: %+v", ev)
		}
	})
}
