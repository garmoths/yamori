package parse

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"yamori/internal/event"
)

var (
	priority = regexp.MustCompile(`^<(\d{1,3})>`)
	// Cisco devices leave out the host, add a year or a counter, or send no time at all. Nothing
	// but these may stand before the %, so text inside another message is never read as a header.
	cisco = regexp.MustCompile(`^(?:\d+: )?(?:[*.]?([A-Z][a-z]{2} +\d{1,2} (?:\d{4} )?\d{2}:\d{2}:\d{2})(?:\.\d+)?(?: (?:UTC|GMT|CES?T|EES?T|[ECMP][SD]T))?(?: ([\w.\-]+))? ?: )?%([A-Z][A-Z0-9_]*)-(\d)-([A-Z0-9_]+): (.*)$`)

	addr       = `([\da-fA-F.:]+)`
	asaDeny    = regexp.MustCompile(`^Deny (\w+) src [^\s:]+:` + addr + `(?:/(\d+))? dst [^\s:]+:` + addr + `(?:/(\d+))?[ (]`)
	asaRefused = regexp.MustCompile(`^(?:Inbound|Deny inbound|Deny) (\w+) (?:connection denied |\(no connection\) )?from ` + addr + `/(\d+) to ` + addr + `/(\d+) `)
	asaBuilt   = regexp.MustCompile(`^Built inbound (\w+) connection \d+ for [^\s:]+:` + addr + `/(\d+) \([^)]*\)(?:\([^)]*\))? to [^\s:]+:` + addr + `/(\d+) `)
	asaLogin   = regexp.MustCompile(`^Login (denied|permitted) from ` + addr + `/(\d+) to [^\s:]+:` + addr + `/(\w+) for user "(.*)"$`)

	netfilter = regexp.MustCompile(`^(?:\[ *\d+\.\d+\] )?(.*?) ?IN=\S* OUT=\S* .*?SRC=` + addr + ` DST=` + addr + ` .*?PROTO=(\w+)(?: SPT=(\d+) DPT=(\d+))?`)
	fortigate = regexp.MustCompile(`^date=(\d{4}-\d{2}-\d{2}) time=(\d{2}:\d{2}:\d{2}) `)
	pair      = regexp.MustCompile(`([\w\-]+)=("(?:[^"\\]|\\.)*"|\S*)`)
)

// Device parses syslog messages from firewalls, routers and switches, which often do not
// follow the syslog standards. A message with a priority but no known layout is kept whole.
func Device(line string, now time.Time) (*event.Event, error) {
	body, pri := line, int64(-1)
	if m := priority.FindStringSubmatch(line); m != nil {
		n, _ := strconv.ParseInt(m[1], 10, 64)
		if n > 191 {
			return nil, ErrFormat
		}
		body, pri = line[len(m[0]):], n
	}
	ev := &event.Event{Fields: map[string]any{}}
	switch m := cisco.FindStringSubmatch(body); {
	case strings.HasPrefix(body, "CEF:") && readCEF(ev, body):
	case m != nil:
		readCisco(ev, m, now)
	case fortigate.MatchString(body):
		readFortiGate(ev, body, now)
	default:
		if known, err := Syslog(line, now); err == nil {
			return known, nil
		} else if pri < 0 {
			return nil, err
		}
		ev.Message = body
	}
	if pri >= 0 {
		ev.Fields["facility"], ev.Fields["severity"] = pri/8, pri%8
	}
	return ev, nil
}

// traffic records a connection that a firewall allowed or denied.
func traffic(ev *event.Event, action, proto, src, srcPort, dst, dstPort string) {
	ev.Source.Category = "firewall"
	ev.Fields["protocol"], ev.Fields["src_ip"], ev.Fields["dst_ip"] = strings.ToLower(proto), src, dst
	if action != "" {
		ev.Fields["action"] = action
	}
	for name, v := range map[string]string{"src_port": srcPort, "dst_port": dstPort} {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			ev.Fields[name] = n
		}
	}
}

func adminLogin(ev *event.Event, ok bool, user, src string) {
	ev.Source.Category = "authentication"
	ev.Fields["action"], ev.Fields["outcome"], ev.Fields["user"], ev.Fields["src_ip"] = "login", "failure", user, src
	if ok {
		ev.Fields["outcome"] = "success"
	}
}

func readCisco(ev *event.Event, m []string, now time.Time) {
	stamp := strings.Join(strings.Fields(m[1]), " ")
	if t, err := time.ParseInLocation("Jan 2 2006 15:04:05", stamp, now.Location()); err == nil {
		ev.Time = t
	} else if t, err := time.ParseInLocation("Jan 2 15:04:05", stamp, now.Location()); err == nil {
		ev.Time = inferYear(t, now)
	}
	msg := m[6]
	ev.Host, ev.Message = m[2], "%"+m[3]+"-"+m[4]+"-"+m[5]+": "+msg
	ev.Source = event.LogSource{Product: "cisco", Service: strings.ToLower(m[3])}
	ev.Fields["event_code"] = m[5]
	if a := asaDeny.FindStringSubmatch(msg + " "); a != nil {
		traffic(ev, "deny", a[1], a[2], a[3], a[4], a[5])
	} else if a := asaRefused.FindStringSubmatch(msg + " "); a != nil {
		traffic(ev, "deny", a[1], a[2], a[3], a[4], a[5])
	} else if a := asaBuilt.FindStringSubmatch(msg + " "); a != nil {
		traffic(ev, "allow", a[1], a[2], a[3], a[4], a[5])
	} else if a := asaLogin.FindStringSubmatch(msg); a != nil {
		adminLogin(ev, a[1] == "permitted", a[6], a[2])
	}
}

func readFortiGate(ev *event.Event, body string, now time.Time) {
	f := map[string]string{}
	for _, m := range pair.FindAllStringSubmatch(body, event.MaxFields/2) {
		v := m[2]
		if len(v) > 1 && v[0] == '"' {
			v = strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(v[1 : len(v)-1])
		}
		if _, seen := f[m[1]]; !seen { // the device writes its own fields before any text from outside
			f[m[1]], ev.Fields[m[1]] = v, v
		}
	}
	zone := now.Location()
	if t, err := time.Parse("-0700", f["tz"]); err == nil {
		zone = t.Location()
	}
	if t, err := time.ParseInLocation(time.DateTime, f["date"]+" "+f["time"], zone); err == nil {
		ev.Time = t
	}
	ev.Host, ev.Message = f["devname"], body
	ev.Source = event.LogSource{Product: "fortinet", Service: "fortigate"}
	switch {
	case f["type"] == "traffic" && f["srcip"] != "":
		action := "allow"
		if f["action"] == "deny" || f["action"] == "blocked" {
			action = "deny"
		}
		traffic(ev, action, f["proto"], f["srcip"], f["srcport"], f["dstip"], f["dstport"])
	case f["type"] == "event" && f["action"] == "login" && f["srcip"] != "":
		adminLogin(ev, f["status"] == "success", f["user"], f["srcip"])
	}
}

// enrichKernel reads packets logged by iptables, nftables and ufw.
func enrichKernel(ev *event.Event) {
	m := netfilter.FindStringSubmatch(ev.Message)
	if m == nil {
		return
	}
	action, prefix := "", strings.ToUpper(m[1])
	for _, w := range []string{"BLOCK", "DROP", "DENY", "DENIED", "REJECT"} {
		if strings.Contains(prefix, w) {
			action = "deny"
		}
	}
	if action == "" && (strings.Contains(prefix, "ALLOW") || strings.Contains(prefix, "ACCEPT")) {
		action = "allow"
	}
	traffic(ev, action, m[4], m[2], m[5], m[3], m[6])
}
