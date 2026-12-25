package parse

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"yamori/internal/event"
)

var combined = regexp.MustCompile(`^(\S+) \S+ (.*?) \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (\d+|-)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?`)

// vhost is the "site:port " that Apache writes first in a log shared by several sites. An IPv6
// address does not match, because it has more than one colon.
var vhost = regexp.MustCompile(`^([A-Za-z0-9._-]+):\d+ `)

// Nginx parses the common, combined and vhost_combined access log formats using Sigma webserver field names.
// Servers can be set to write JSON instead, into a file with the same name.
func Nginx(line string, now time.Time) (*event.Event, error) {
	if strings.HasPrefix(line, "{") {
		return JSON(line, now)
	}
	site := vhost.FindStringSubmatch(line)
	rest := line
	if site != nil {
		rest = line[len(site[0]):]
	}
	if site == nil { // the same without a port, as in "$host $remote_addr"
		name, after, _ := strings.Cut(line, " ")
		if ip, _, _ := strings.Cut(after, " "); !isIP(name) && isIP(ip) {
			site, rest = []string{"", name}, after
		}
	}
	m := combined.FindStringSubmatch(rest)
	if m == nil {
		return nil, ErrFormat
	}
	t, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[3])
	if err != nil {
		return nil, ErrFormat
	}
	status, _ := strconv.ParseInt(m[5], 10, 64)
	f := map[string]any{"c-ip": m[1], "src_ip": m[1], "sc-status": status}
	if site != nil {
		f["cs-host"] = site[1]
	}
	if m[2] != "-" {
		f["cs-username"] = m[2]
	}
	if n, err := strconv.ParseInt(m[6], 10, 64); err == nil {
		f["sc-bytes"] = n
	}
	if m[7] != "" && m[7] != "-" {
		f["cs-referer"] = m[7]
	}
	if m[8] != "" && m[8] != "-" {
		f["cs-user-agent"] = m[8]
	}
	// Malformed request lines are common in attacks, so they are kept rather than rejected.
	if p := strings.SplitN(m[4], " ", 3); len(p) == 3 {
		setRequest(f, p[0], p[1], p[2])
	} else {
		f["malformed_request"] = m[4]
	}
	return &event.Event{Time: t, Message: line, Fields: f,
		Source: event.LogSource{Product: "nginx", Service: "access", Category: "webserver"}}, nil
}

func setRequest(f map[string]any, method, uri, version string) {
	f["cs-method"], f["cs-uri"], f["cs-version"] = method, uri, version
	stem, query, _ := strings.Cut(uri, "?")
	f["cs-uri-stem"], f["cs-uri-query"] = stem, query
	f["cs-uri-decoded"] = decode(uri)
}

func isIP(s string) bool { _, err := netip.ParseAddr(s); return err == nil }

// decode undoes up to three layers of percent-encoding so rules see double-encoded payloads.
func decode(uri string) string {
	path, query, found := strings.Cut(uri, "?")
	for range 3 {
		path, query = unescape(path, false), unescape(query, true)
	}
	if found {
		path += "?" + query
	}
	return strings.ToValidUTF8(path, "\uFFFD")
}

// unescape decodes what is valid and keeps the rest. Giving up at the first bad sequence, as
// net/url does, would let a request hide everything behind one "%zz". A plus sign only stands
// for a space in the query.
func unescape(s string, plus bool) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b = append(b, byte(n))
				i += 2
				continue
			}
		}
		if s[i] == '+' && plus {
			b = append(b, ' ')
		} else {
			b = append(b, s[i])
		}
	}
	return string(b)
}
