package parse

import (
	"fmt"
	"testing"
	"time"
)

func TestDevice(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct{ line, host, source, want string }{
		{`<166>Dec 24 2026 10:00:00 fw-1 : %ASA-4-106023: Deny tcp src outside:203.0.113.9/4711 dst inside:10.0.0.5/22 by access-group "out" [0x0, 0x0]`, "fw-1", "cisco/asa/firewall", "deny tcp 203.0.113.9 4711 10.0.0.5 22"},
		{`<164>Dec 24 2026 10:00:00: %ASA-4-106023: Deny icmp src outside:203.0.113.9 dst inside:10.0.0.5 (type 8, code 0) by access-group "out"`, "", "cisco/asa/firewall", "deny icmp 203.0.113.9 <nil> 10.0.0.5 <nil>"},
		{`<162>%ASA-2-106001: Inbound TCP connection denied from 203.0.113.9/80 to 10.0.0.5/443 flags SYN on interface outside`, "", "cisco/asa/firewall", "deny tcp 203.0.113.9 80 10.0.0.5 443"},
		{`<166>%ASA-6-106015: Deny TCP (no connection) from 2001:db8::1/80 to 10.0.0.5/443 flags ACK on interface outside`, "", "cisco/asa/firewall", "deny tcp 2001:db8::1 80 10.0.0.5 443"},
		{`<166>%ASA-6-302013: Built inbound TCP connection 9 for outside:203.0.113.9/80 (203.0.113.9/80) to inside:10.0.0.5/443 (198.51.100.1/443)`, "", "cisco/asa/firewall", "allow tcp 203.0.113.9 80 10.0.0.5 443"},
		{`<189>45: *Dec 24 10:00:00.483 UTC: %SYS-5-CONFIG_I: Configured from console by vty2 (10.34.195.36)`, "", "cisco/sys/", "<nil> <nil> <nil> <nil> <nil> <nil>"},
		{`<4>Dec 24 10:00:00 gw kernel: [ 1234.5] [UFW BLOCK] IN=eth0 OUT= MAC=00:11 SRC=203.0.113.9 DST=10.0.0.5 LEN=40 TOS=0x00 TTL=244 ID=5 PROTO=TCP SPT=4711 DPT=3389 WINDOW=1024 SYN`, "gw", "linux/kernel/firewall", "deny tcp 203.0.113.9 4711 10.0.0.5 3389"},
		{`<189>date=2026-12-24 time=12:00:00 devname="fg-1" devid="FG1" tz="+0200" type="traffic" srcip=10.0.0.7 srcport=5000 dstip=192.0.2.1 dstport=443 action="deny" proto=6 url="x srcip=8.8.8.8 \" dstport=1"`, "fg-1", "fortinet/fortigate/firewall", "deny 6 10.0.0.7 5000 192.0.2.1 443"},
		{`<189>a layout nobody knows`, "", "//", "<nil> <nil> <nil> <nil> <nil> <nil>"},
		// Text chosen by an attacker must not be read as a header or as packet fields.
		{`<38>Dec 24 10:00:00 web-1 sshd[1]: Invalid user %ASA-4-106023: Deny tcp src a:1.1.1.1/1 dst b:2.2.2.2/2  from 203.0.113.9 port 5`, "web-1", "linux/sshd/", "invalid_user <nil> 203.0.113.9 <nil> <nil> <nil>"},
		{`<38>Dec 24 10:00:00 web-1 app: IN=a OUT= SRC=1.1.1.1 DST=2.2.2.2 LEN=1 PROTO=TCP SPT=1 DPT=2`, "web-1", "linux/app/", "<nil> <nil> <nil> <nil> <nil> <nil>"},
	} {
		ev, err := Line("network", c.line, now)
		if err != nil {
			t.Errorf("%s: %v", c.line, err)
			continue
		}
		f := ev.Fields
		if got := fmt.Sprint(f["action"], " ", f["protocol"], " ", f["src_ip"], " ", f["src_port"], " ", f["dst_ip"], " ", f["dst_port"]); got != c.want {
			t.Errorf("%s\n got %s\nwant %s", c.line, got, c.want)
		}
		if src := ev.Source.Product + "/" + ev.Source.Service + "/" + ev.Source.Category; src != c.source || ev.Host != c.host {
			t.Errorf("%s: %s on %q", c.line, src, ev.Host)
		}
	}
	if ev, _ := Line("network", `<189>date=2026-12-24 time=12:00:00 devname="fg-1" tz="+0200" type="event" action="login" status="failed" user="admin" srcip=203.0.113.9 `, now); ev.Fields["outcome"] != "failure" || !ev.Time.Equal(now.Add(-2*time.Hour)) {
		t.Errorf("FortiGate login: %v %v", ev.Time, ev.Fields)
	}
	if ev, _ := Line("network", `<166>%ASA-6-605004: Login denied from 203.0.113.9/80 to outside:10.0.0.1/ssh for user "a" from 1.1.1.1/2 to b:3.3.3.3/ssh for user "x"`, now); ev.Fields["src_ip"] != "203.0.113.9" || ev.Fields["outcome"] != "failure" {
		t.Errorf("ASA login: %v", ev.Fields)
	}
	for _, l := range []string{"no priority", "<999>x"} {
		if _, err := Line("network", l, now); err == nil {
			t.Errorf("%q accepted", l)
		}
	}
	// journald knows that this did not come from the kernel.
	ev, _ := Line("journald", `{"__REALTIME_TIMESTAMP":"1798100000000000","_HOSTNAME":"h","SYSLOG_IDENTIFIER":"kernel","_TRANSPORT":"syslog","_EXE":"/usr/bin/logger","MESSAGE":"[UFW BLOCK] IN=a OUT= SRC=1.1.1.1 DST=2.2.2.2 LEN=1 PROTO=TCP SPT=1 DPT=2"}`, now)
	if ev.Fields["src_ip"] != nil || ev.Fields["claimed_process"] != "kernel" {
		t.Errorf("forged kernel entry: %v", ev.Fields)
	}
}
