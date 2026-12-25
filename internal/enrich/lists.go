package enrich

import (
	"net/netip"
	"regexp"
	"strings"

	"yamori/internal/event"
)

// Lists is an immutable set of indicators. A nil *Lists matches nothing.
type Lists struct {
	exact map[string]string // address, domain or hash -> name of its list
	links map[string]string // host and path
	nets  map[netip.Prefix]string
	bits  map[bool][]int // prefix lengths in use, by whether the address is IPv4
}

// NewLists builds the lookup tables. byName maps a list name to indicators from Parse.
func NewLists(byName map[string][]string) *Lists {
	l := &Lists{exact: map[string]string{}, links: map[string]string{}, nets: map[netip.Prefix]string{}, bits: map[bool][]int{}}
	seen := map[netip.Prefix]bool{}
	for name, items := range byName {
		for _, it := range items {
			if p, err := netip.ParsePrefix(it); err == nil {
				l.nets[p] = name
				if k := netip.PrefixFrom(zero(p.Addr().Is4()), p.Bits()); !seen[k] {
					seen[k] = true
					l.bits[p.Addr().Is4()] = append(l.bits[p.Addr().Is4()], p.Bits())
				}
				continue
			}
			if strings.Contains(it, "/") {
				l.links[it] = name
				continue
			}
			l.exact[it] = name
		}
	}
	return l
}

func zero(v4 bool) netip.Addr {
	if v4 {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}

// maxScan bounds the work per event. Long text beyond it is rarely an address.
const maxScan = 16 << 10

// Match looks at every word of every field, so it also finds the domain inside
// "curl http://bad.example/x | sh". Of several hits the alphabetically first is returned.
func (l *Lists) Match(ev *event.Event) (indicator, list string, ok bool) {
	if l == nil || len(l.exact)+len(l.nets)+len(l.links) == 0 {
		return "", "", false
	}
	budget := maxScan
	look := func(s string) {
		s = s[:min(len(s), budget)]
		budget -= len(s)
		for rest := s; len(l.links) > 0; {
			_, after, found := strings.Cut(rest, "://")
			if !found {
				break
			}
			if hit := link(after); l.links[hit] != "" && (!ok || hit < indicator) {
				indicator, list, ok = hit, l.links[hit], true
			}
			rest = after
		}
		words(s, func(w string) {
			if hit, name := l.word(w); name != "" && (!ok || hit < indicator) {
				indicator, list, ok = hit, name, true
			}
		})
	}
	// Known address fields first, so that padding elsewhere cannot use up the budget.
	src, _ := ev.Fields["src_ip"].(string)
	look(src)
	look(ev.Message)
	for k, v := range ev.Fields {
		if k == "src_ip" || k == "agent" {
			continue
		}
		switch t := v.(type) {
		case string:
			look(t)
		case []any:
			for _, x := range t {
				if s, isText := x.(string); isText {
					look(s)
				}
			}
		}
	}
	return indicator, list, ok
}

// link reads the host and the path of an address up to where it ends in a text. The host has no
// upper case letters and no port, the path stays as it is.
func link(s string) string {
	if i := strings.IndexAny(s, " \t\r\n\"'<>|;,)#`"); i >= 0 {
		s = s[:i]
	}
	host, path, _ := strings.Cut(s, "/")
	host = strings.ToLower(host[strings.LastIndexByte(host, '@')+1:])
	host, _, _ = strings.Cut(host, ":")
	if path = strings.TrimRight(path, "."); path == "" {
		return ""
	}
	return strings.TrimSuffix(host, ".") + "/" + path
}

func words(s string, f func(string)) {
	start := -1
	for i := 0; i <= len(s); i++ {
		if i < len(s) {
			c := s[i]
			if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c == '.' || c == '-' || c == ':' || c == '_' {
				if start < 0 {
					start = i
				}
				continue
			}
		}
		if start >= 0 {
			if w := strings.Trim(s[start:i], ".-"); len(w) >= 3 && len(w) <= 253 {
				f(w)
			}
			start = -1
		}
	}
}

func (l *Lists) word(w string) (indicator, list string) {
	trimmed := strings.Trim(w, ":")
	host, _, _ := strings.Cut(trimmed, ":") // without a port
	for _, s := range [...]string{w, trimmed, host} {
		// Failed attempts allocate, so words that cannot be addresses are left out.
		if v6 := strings.Count(s, ":") > 1; !v6 && (s == "" || s[0] < '0' || s[0] > '9' || strings.Count(s, ".") != 3) {
			continue
		}
		if ip, err := netip.ParseAddr(s); err == nil {
			return l.address(ip)
		}
	}
	w = host
	if !strings.Contains(w, ".") && len(w) != 32 && len(w) != 40 && len(w) != 64 {
		return "", ""
	}
	w = strings.ToLower(w)
	for {
		if name, ok := l.exact[w]; ok {
			return w, name
		}
		_, parent, ok := strings.Cut(w, ".") // a listed domain covers its subdomains
		if !ok {
			return "", ""
		}
		w = parent
	}
}

func (l *Lists) address(ip netip.Addr) (indicator, list string) {
	ip = ip.Unmap().WithZone("")
	if name, ok := l.exact[ip.String()]; ok {
		return ip.String(), name
	}
	for _, bits := range l.bits[ip.Is4()] {
		if p, err := ip.Prefix(bits); err == nil {
			if name, ok := l.nets[p]; ok {
				return ip.String(), name
			}
		}
	}
	return "", ""
}

var (
	domain = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:xn--[a-z0-9-]{0,58}[a-z0-9]|[a-z]{2,63})$`)
	hash   = regexp.MustCompile(`^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$`)
	refang = strings.NewReplacer("[.]", ".", "(.)", ".", "[:]", ":", "hxxp", "http", "hXXp", "http", "HXXP", "http")
)

// Parse reads the usual formats of public feeds: one indicator per line, CSV, or a hosts file,
// with comments and with "defanged" entries such as hxxp://bad[.]example. Private and very
// large networks are skipped, because they would mark ordinary traffic as malicious.
func Parse(text string) (items, skipped []string) {
	seen := map[string]bool{}
	for line := range strings.Lines(strings.TrimPrefix(text, "\uFEFF")) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		it := ""
		for _, col := range strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ';' || r == '\t' || r == ' ' || r == '|' }) {
			if strings.HasPrefix(col, "#") {
				break
			}
			if it = normalize(col); it != "" {
				break
			}
		}
		if it == "" {
			skipped = append(skipped, line)
			continue
		}
		if !seen[it] {
			seen[it] = true
			items = append(items, it)
		}
	}
	return items, skipped
}

func normalize(s string) string {
	s = refang.Replace(strings.Trim(s, `"'`))
	if _, rest, ok := strings.Cut(s, "://"); ok {
		// Only this page is known to be bad. Its host may be GitHub or Google Drive. An address
		// without a name is another matter: ordinary sites have one.
		if l := link(rest); l != "" {
			if host, _, _ := strings.Cut(l, "/"); len(l) <= 2000 && domain.MatchString(host) {
				return l
			}
		}
	}
	s = strings.ToLower(s)
	if _, rest, ok := strings.Cut(s, "://"); ok {
		s, _, _ = strings.Cut(rest, "/")
		s = s[strings.LastIndexByte(s, '@')+1:]
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
		if p.IsSingleIP() {
			return address(p.Addr())
		}
		if !p.IsValid() || p.Addr().Is4() && p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 19 || address(p.Addr()) == "" {
			return ""
		}
		return p.String()
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return address(ap.Addr())
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return address(ip)
	}
	if host, port, ok := strings.Cut(s, ":"); ok && strings.Trim(port, "0123456789") == "" {
		s = host
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "*."), ".")
	if len(s) <= 253 && domain.MatchString(s) || hash.MatchString(s) {
		return s
	}
	return ""
}

func address(ip netip.Addr) string {
	ip = ip.Unmap().WithZone("")
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return ""
	}
	return ip.String()
}
