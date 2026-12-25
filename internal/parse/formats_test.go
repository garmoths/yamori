package parse

import (
	"testing"
	"time"
)

func TestSyslogMessagesAboutLogins(t *testing.T) {
	for msg, want := range map[string]map[string]any{
		"sshd[1]: message repeated 11 times: [ Failed password for root from 203.0.113.9 port 22 ssh2]":                                                        {"action": "login", "outcome": "failure", "user": "root", "src_ip": "203.0.113.9", "repeated": int64(11)},
		"sshd[1]: Connection closed by authenticating user root 203.0.113.9 port 40022 [preauth]":                                                              {"action": "login_aborted", "user": "root", "src_ip": "203.0.113.9", "user_exists": true, "outcome": nil},
		"sshd[1]: Disconnected from invalid user x 8.8.8.8 port 1 2001:db8::9 port 40022 [preauth]":                                                            {"action": "login_aborted", "user": "x 8.8.8.8 port 1", "src_ip": "2001:db8::9", "user_exists": false},
		"sshd[1]: Disconnected from user bob 203.0.113.9 port 40022":                                                                                           {"action": nil},
		"sshd[1]: error: maximum authentication attempts exceeded for invalid user bob from 203.0.113.9 port 40022 ssh2 [preauth]":                             {"action": "login_error", "user": "bob", "src_ip": "203.0.113.9"},
		"sshd[1]: error: PAM: Authentication failure for root from 203.0.113.9":                                                                                {"action": "login_error", "user": "root", "src_ip": "203.0.113.9"},
		"sshd[1]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9  user=root":                              {"action": nil}, // counted by the message above
		"su[1]: pam_unix(su:auth): authentication failure; logname=bob uid=1000 euid=0 tty=pts/0 ruser=bob rhost=  user=root":                                  {"action": "login", "outcome": "failure", "user": "root", "src_ip": nil, "pam_service": "su"},
		"vsftpd[1]: pam_unix(vsftpd:auth): authentication failure; logname= uid=0 euid=0 tty=ftp ruser=x rhost=203.0.113.9":                                    {"action": "login", "user": nil, "src_ip": "203.0.113.9"},
		"login[1]: pam_unix(login:auth): authentication failure; logname=LOGIN uid=0 euid=0 tty=/dev/tty1 ruser= rhost=8.8.8.8 rhost=mail.example.com  user=a": {"src_ip": nil, "user": "a"},
		"CRON[1]: (root) CMD (cd / && run-parts (all))":                                                                                                        {"action": "cron", "target_user": "root", "user": nil, "CommandLine": "cd / && run-parts (all)"},
	} {
		wantFields(t, mustParse(t, "syslog", "Dec 24 21:58:01 web1 "+msg), want)
	}
}

func TestTimes(t *testing.T) {
	want := time.Date(2026, 12, 24, 10, 0, 0, 250e6, time.UTC)
	east := time.FixedZone("", 3*3600)
	for _, c := range [][2]string{
		{"syslog", "Dec 24 13:00:00.250 web1 app[7]: x"}, {"syslog", "2026-12-24 13:00:00.25 web1 app[7]: x"},
		{"syslog", "2026-12-24T13:00:00.250+0300 web1 app[7]: x"}, {"syslog", "<13>2026-12-24T10:00:00.250000Z web1 app[7]: x"},
		{"json", `{"ts":1798106400.25}`}, {"json", `{"timestamp":1798106400250}`}, {"json", `{"time":1798106400250000}`}, {"json", `{"ts":1798106400250000000}`},
		{"json", `{"time":"2026-12-24T13:00:00.25+0300"}`}, {"json", `{"time":"2026-12-24 10:00:00.250"}`}, {"json", `{"time":42,"ts":1798106400.25}`},
	} {
		ev, err := Line(c[0], c[1], now.In(east))
		if err != nil {
			t.Errorf("%s: %v", c[1], err)
			continue
		}
		if !ev.Time.Equal(want) {
			t.Errorf("%s: %v", c[1], ev.Time)
		}
		if c[0] == "syslog" && (ev.Host != "web1" || ev.Fields["pid"] != int64(7)) {
			t.Errorf("%s: %+v", c[1], ev)
		}
	}
	for _, s := range []string{`{"ts":42}`, `{"ts":-5}`, `{"ts":1e300}`, `{"ts":"1"}`, `{"ts":true}`} {
		if ev := mustParse(t, "json", s); !ev.Time.Equal(now) {
			t.Errorf("%s: %v", s, ev.Time)
		}
	}
}

func TestSiteNameInFront(t *testing.T) {
	const rest = ` - - [24/Dec/2026:21:00:00 +0300] "GET / HTTP/1.1" 200 12 "-" "x"`
	wantFields(t, mustParse(t, "nginx", "example.com 198.51.100.7"+rest), map[string]any{"src_ip": "198.51.100.7", "cs-host": "example.com"})
	wantFields(t, mustParse(t, "nginx", "example.com 2001:db8::7"+rest), map[string]any{"src_ip": "2001:db8::7", "cs-host": "example.com"})
	wantFields(t, mustParse(t, "nginx", "198.51.100.7"+rest), map[string]any{"src_ip": "198.51.100.7", "cs-host": nil})
}
