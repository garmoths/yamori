package parse

import (
	"regexp"
	"strconv"
	"strings"

	"yamori/internal/event"
)

var (
	cefHeader = regexp.MustCompile(`^CEF:\d\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|(.*)$`)
	cefKey    = regexp.MustCompile(`(?:^| )([A-Za-z0-9_.\-\[\]]{1,64})=`)
	cefText   = strings.NewReplacer(`\|`, `|`, `\=`, `=`, `\n`, " ", `\r`, " ", `\\`, `\`)
	cefName   = map[string]string{"suser": "user", "src": "src_ip", "dst": "dst_ip", "spt": "src_port", "dpt": "dst_port", "proto": "protocol"}
)

// readCEF reads a message in the Common Event Format of security products. The first value of a
// key counts, because text from outside, such as a requested address, mostly comes later.
func readCEF(ev *event.Event, text string) bool {
	m := cefHeader.FindStringSubmatch(text)
	if m == nil {
		return false
	}
	f, ext := map[string]string{}, m[7]
	keys := cefKey.FindAllStringSubmatchIndex(ext, event.MaxFields/2)
	for i, k := range keys {
		end := len(ext)
		if i+1 < len(keys) {
			end = keys[i+1][0]
		}
		name, v := ext[k[2]:k[3]], cefText.Replace(strings.TrimSpace(ext[k[1]:end]))
		if _, seen := f[name]; !seen && v != "" {
			f[name], ev.Fields[name] = v, v
		}
	}
	id := func(s string) string { return strings.ReplaceAll(strings.ToLower(cefText.Replace(s)), " ", "_") }
	ev.Source = event.LogSource{Product: id(m[1]), Service: id(m[2])}
	ev.Fields["event_code"], ev.Fields["event_name"], ev.Fields["event_severity"] = cefText.Replace(m[4]), cefText.Replace(m[5]), cefText.Replace(m[6])
	ev.Message = strings.TrimSpace(cefText.Replace(m[5]) + ": " + cefText.Replace(ext))
	for from, to := range cefName {
		if v := f[from]; v != "" {
			ev.Fields[to] = v
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && strings.HasSuffix(to, "_port") {
				ev.Fields[to] = n
			}
		}
	}
	if f["suser"] == "" && f["duser"] != "" {
		ev.Fields["user"] = f["duser"]
	}
	if isIP(f["src"]) && isIP(f["dst"]) {
		switch act := strings.ToLower(f["act"]); {
		case containsAny(act, "deny", "denied", "block", "drop", "reject", "reset"):
			ev.Source.Category, ev.Fields["action"] = "firewall", "deny"
		case containsAny(act, "allow", "accept", "permit", "pass"):
			ev.Source.Category, ev.Fields["action"] = "firewall", "allow"
		}
	}
	return true
}

func containsAny(s string, words ...string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}
