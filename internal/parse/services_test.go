package parse_test

import (
	"testing"
	"time"

	"yamori/internal/parse"
)

func TestMoreSources(t *testing.T) {
	type f = map[string]any
	for _, c := range []struct {
		format, line string
		source       string // product/service/category
		want         f
	}{
		{"syslog", `Dec 25 10:00:00 mx dovecot: imap-login: Disconnected: Connection closed (auth failed, 5 attempts in 20 secs): user=<bob>, method=PLAIN, rip=203.0.113.9, lip=192.0.2.1, TLS, session=<x>`,
			"linux/dovecot/", f{"action": "login", "outcome": "failure", "user": "bob", "src_ip": "203.0.113.9", "repeated": int64(5), "login_type": "mail"}},
		{"syslog", `Dec 25 10:00:00 mx dovecot: imap-login: Aborted login (auth failed, 1 attempts in 2 secs): user=<a>, method=PLAIN, rip=192.0.2.7, lip=1>, method=PLAIN, rip=203.0.113.9, lip=192.0.2.1`,
			"linux/dovecot/", f{"src_ip": "203.0.113.9", "repeated": nil}},
		{"syslog", `Dec 25 10:00:00 mx dovecot: pop3-login: Login: user=<bob>, method=PLAIN, rip=2001:db8::9, lip=2001:db8::1, mpid=7`,
			"linux/dovecot/", f{"outcome": "success", "user": "bob", "src_ip": "2001:db8::9"}},
		{"syslog", `Dec 25 10:00:00 mx dovecot: imap-login: Disconnected: Inactivity (no auth attempts in 0 secs): user=<>, rip=203.0.113.9, lip=192.0.2.1`,
			"linux/dovecot/", f{"action": nil}},
		{"syslog", `Dec 25 10:00:00 mx postfix/smtpd[12]: warning: unknown[203.0.113.9]: SASL LOGIN authentication failed: UGFzc3dvcmQ6`,
			"linux/postfix/", f{"outcome": "failure", "src_ip": "203.0.113.9", "user": nil, "login_type": "mail"}},
		{"syslog", `Dec 25 10:00:00 mx postfix/submission/smtpd[12]: warning: host.example[203.0.113.9]: SASL PLAIN authentication failed: (reason unavailable), sasl_username=bob@example.com`,
			"linux/postfix/", f{"outcome": "failure", "user": "bob@example.com"}},
		{"syslog", `Dec 25 10:00:00 mx postfix/smtpd[12]: 4A1B2C: client=host.example[203.0.113.9], sasl_method=PLAIN, sasl_username=bob`,
			"linux/postfix/", f{"outcome": "success", "user": "bob", "src_ip": "203.0.113.9"}},
		{"syslog", `Fri Dec 25 10:00:00 2026 [pid 77] [bob] FAIL LOGIN: Client "::ffff:203.0.113.9"`,
			"linux/vsftpd/", f{"outcome": "failure", "user": "bob", "src_ip": "203.0.113.9", "login_type": "ftp"}},
		{"syslog", `Dec 25 10:00:00 web sshd[1]: Accepted publickey for bob from 203.0.113.9 port 2222 ssh2: ED25519 SHA256:abcdef`,
			"linux/sshd/", f{"outcome": "success", "key_type": "ED25519", "key_fingerprint": "SHA256:abcdef", "src_port": int64(2222)}},
		{"syslog", `<165>1 2026-12-25T10:00:00Z fw1 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636.1.1.1.2.26 source-address="203.0.113.9" destination-port="22" note="a \"quoted\] word"] session denied`,
			"linux/RT_FLOW/", f{"msgid": "RT_FLOW_SESSION_DENY", "src_ip": "203.0.113.9", "dst_port": int64(22), "note": `a "quoted] word`}},
		{"network", `<134>Dec 25 10:00:00 fw CEF:0|Palo Alto|PAN\|OS|1|100|SQL injection|8|src=203.0.113.9 dst=10.0.0.1 spt=5555 dpt=443 act=blocked suser=bob request=/?a\=1 src=192.0.2.7 msg=hello world`,
			"palo_alto/pan|os/firewall", f{"src_ip": "203.0.113.9", "dst_ip": "10.0.0.1", "dst_port": int64(443), "action": "deny", "user": "bob", "msg": "hello world", "event_name": "SQL injection", "event_severity": "8", "request": "/?a=1"}},
		{"network", `<134>CEF:0|V|P|1|1|Login|3|duser=eve outcome=failure`, "v/p/", f{"user": "eve", "outcome": "failure"}},
		// Only the program itself can say that a message is in this format.
		{"syslog", `Dec 25 10:00:00 web app[1]: CEF:0|V|P|1|1|x|3|src=203.0.113.9`, "linux/app/", f{"src_ip": nil}},
		{"json", `{"@timestamp":"2026-12-25T10:00:00Z","source":{"ip":"203.0.113.9","port":5},"user":{"name":"bob"},"event":{"outcome":"failure"},"host":{"name":"web1"},"message":"x"}`,
			"//", f{"src_ip": "203.0.113.9", "src_port": int64(5), "user": "bob", "outcome": "failure"}},
		{"json", `{"src_ip":"192.0.2.1","source":{"ip":"203.0.113.9"}}`, "//", f{"src_ip": "192.0.2.1"}},
		{"nginx", `{"time_local":"25/Dec/2026:10:00:00 +0000","remote_addr":"203.0.113.9","request_uri":"/?id=1%27%20union%20select","status":"200","request_method":"GET","http_user_agent":"sqlmap","host":"shop.example","remote_user":"-"}`,
			"nginx/access/webserver", f{"src_ip": "203.0.113.9", "sc-status": int64(200), "cs-uri-decoded": "/?id=1' union select", "cs-user-agent": "sqlmap", "cs-host": "shop.example", "cs-username": nil, "user": nil}},
		{"nginx", `{"remote_addr":"203.0.113.9","request":"GET /a?b=c HTTP/1.1","status":404}`, "nginx/access/webserver", f{"cs-uri-stem": "/a", "cs-uri-query": "b=c"}},
		{"json", `{"level":"info","ts":1798192800.5,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"203.0.113.9","remote_port":"5","client_ip":"203.0.113.9","proto":"HTTP/2.0","method":"POST","host":"shop.example","uri":"/login","headers":{"User-Agent":["curl/8"]}},"user_id":"","size":12,"status":401}`,
			"caddy/access/webserver", f{"src_ip": "203.0.113.9", "cs-method": "POST", "cs-uri-stem": "/login", "sc-status": int64(401), "sc-bytes": int64(12), "cs-user-agent": "curl/8", "cs-host": "shop.example"}},
		{"json", `{"ClientHost":"203.0.113.9","ClientUsername":"-","DownstreamStatus":200,"RequestHost":"shop.example","RequestMethod":"GET","RequestPath":"/../etc/passwd","RequestProtocol":"HTTP/1.1","StartUTC":"2026-12-25T10:00:00.1Z","request_User-Agent":"x"}`,
			"traefik/access/webserver", f{"cs-uri": "/../etc/passwd", "cs-user-agent": "x"}},
		{"json", `{"timestamp":"2026-12-25T10:00:00.000000+0000","event_type":"alert","src_ip":"203.0.113.9","src_port":1,"dest_ip":"10.0.0.1","dest_port":80,"alert":{"signature":"ET EXPLOIT x","severity":1}}`,
			"suricata/alert/", f{"dst_ip": "10.0.0.1", "dst_port": int64(80), "alert.severity": int64(1)}},
	} {
		ev, err := parse.Line(c.format, c.line, time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
		if err != nil {
			t.Errorf("%.60s: %v", c.line, err)
			continue
		}
		if got := ev.Source.Product + "/" + ev.Source.Service + "/" + ev.Source.Category; got != c.source {
			t.Errorf("%.60s: source %s, want %s", c.line, got, c.source)
		}
		for k, v := range c.want {
			if ev.Fields[k] != v {
				t.Errorf("%.60s: %s = %v, want %v", c.line, k, ev.Fields[k], v)
			}
		}
		if ev.Time.Hour() != 10 && c.format != "json" && ev.Fields["time_local"] != nil {
			t.Errorf("%.60s: time %v", c.line, ev.Time)
		}
	}
	ev, _ := parse.Line("nginx", `{"remote_addr":"203.0.113.9","request":"GET / HTTP/1.1","status":200,"host":"shop.example"}`, time.Now())
	if ev.Host != "" {
		t.Errorf("the site %q is taken for the machine", ev.Host)
	}
}
