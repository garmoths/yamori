package parse

import (
	"strconv"
	"strings"

	"yamori/internal/event"
)

// aliases are the names that other programs give to the fields the rules use. The first one that
// is present counts.
var aliases = []struct {
	name string
	from []string
}{
	{"src_ip", []string{"source.ip", "client.ip", "remote_addr", "source-address"}},
	{"src_port", []string{"source.port", "client.port", "remote_port", "source-port"}},
	{"dst_ip", []string{"destination.ip", "dest_ip", "destination-address"}},
	{"dst_port", []string{"destination.port", "dest_port", "destination-port"}},
	{"user", []string{"user.name", "remote_user"}},
	{"outcome", []string{"event.outcome"}},
	{"CommandLine", []string{"process.command_line"}},
	{"Image", []string{"process.executable"}},
}

// adopt copies well-known names. A field that exists already is never changed.
func adopt(f map[string]any) {
	for _, a := range aliases {
		if _, ok := f[a.name]; ok || len(f) >= event.MaxFields {
			continue
		}
		for _, k := range a.from {
			v, ok := f[k]
			if s, text := v.(string); !ok || text && (s == "" || s == "-") {
				continue
			}
			if s, text := v.(string); text && strings.HasSuffix(a.name, "_port") {
				n, err := strconv.ParseInt(s, 10, 64)
				if err != nil {
					continue
				}
				v = n
			}
			f[a.name] = v
			break
		}
	}
}

// layout says where a web server that writes JSON puts what the web rules look at.
type layout struct {
	product                                                             string
	ip, method, uri, status, version, host, agent, referer, bytes, user []string
}

var webLayouts = []layout{
	{product: "caddy", ip: []string{"request.client_ip", "request.remote_ip"}, method: []string{"request.method"}, uri: []string{"request.uri"}, status: []string{"status"},
		version: []string{"request.proto"}, host: []string{"request.host"}, agent: []string{"request.headers.User-Agent"}, referer: []string{"request.headers.Referer"}, bytes: []string{"size"}, user: []string{"user_id"}},
	{product: "traefik", ip: []string{"ClientHost"}, method: []string{"RequestMethod"}, uri: []string{"RequestPath"}, status: []string{"DownstreamStatus"},
		version: []string{"RequestProtocol"}, host: []string{"RequestHost"}, agent: []string{"request_User-Agent"}, referer: []string{"request_Referer"}, bytes: []string{"DownstreamContentSize"}, user: []string{"ClientUsername"}},
	{product: "nginx", ip: []string{"remote_addr"}, method: []string{"request_method"}, uri: []string{"request_uri"}, status: []string{"status"},
		version: []string{"server_protocol"}, host: []string{"server_name", "host", "http_host"}, agent: []string{"http_user_agent"}, referer: []string{"http_referer"}, bytes: []string{"body_bytes_sent", "bytes_sent"}, user: []string{"remote_user"}},
	{product: "webserver", ip: []string{"source.ip", "client.ip", "source.address"}, method: []string{"http.request.method"}, uri: []string{"url.original", "url.path"}, status: []string{"http.response.status_code"},
		version: []string{"http.version"}, host: []string{"url.domain"}, agent: []string{"user_agent.original"}, referer: []string{"http.request.referrer"}, bytes: []string{"http.response.body.bytes"}, user: []string{"user.name"}},
}

// field returns the first of several fields as text. Headers are lists with one value.
func field(f map[string]any, names []string) string {
	for _, k := range names {
		v := f[k]
		if list, ok := v.([]any); ok && len(list) > 0 {
			v = list[0]
		}
		switch t := v.(type) {
		case string:
			if t != "" && t != "-" {
				return t
			}
		case int64:
			return strconv.FormatInt(t, 10)
		}
	}
	return ""
}

// webRequest recognizes an access log entry and adds the fields that Nginx sets.
func webRequest(ev *event.Event) bool {
	f := ev.Fields
	for _, l := range webLayouts {
		method, uri := field(f, l.method), field(f, l.uri)
		if line := strings.SplitN(field(f, []string{"request"}), " ", 3); l.product == "nginx" && uri == "" && len(line) == 3 {
			method, uri = line[0], line[1]
		}
		status, err := strconv.ParseInt(field(f, l.status), 10, 64)
		ip := field(f, l.ip)
		if method == "" || uri == "" || ip == "" || err != nil {
			continue
		}
		if len(f) > event.MaxFields-14 {
			return false
		}
		f["c-ip"], f["src_ip"], f["sc-status"] = ip, ip, status
		setRequest(f, method, uri, field(f, l.version))
		for name, from := range map[string][]string{"cs-host": l.host, "cs-user-agent": l.agent, "cs-referer": l.referer, "cs-username": l.user} {
			if v := field(f, from); v != "" {
				f[name] = v
			}
		}
		if n, err := strconv.ParseInt(field(f, l.bytes), 10, 64); err == nil {
			f["sc-bytes"] = n
		}
		ev.Source = event.LogSource{Product: l.product, Service: "access", Category: "webserver"}
		return true
	}
	return false
}

// suricata reads a line of eve.json.
func suricata(ev *event.Event) bool {
	f := ev.Fields
	kind, _ := f["event_type"].(string)
	src, _ := f["src_ip"].(string)
	if _, flow := f["dest_ip"]; kind == "" || src == "" || !flow {
		return false
	}
	ev.Source = event.LogSource{Product: "suricata", Service: kind}
	if s, _ := f["alert.signature"].(string); s != "" {
		dst, _ := f["dest_ip"].(string)
		ev.Message = s + ": " + src + " -> " + dst
	}
	return true
}
