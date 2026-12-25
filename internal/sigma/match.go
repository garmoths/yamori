package sigma

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"yamori/internal/event"
)

// ctx carries one event through evaluation and caches lower-cased field values,
// because many rules look at the same few fields.
type ctx struct {
	ev    *event.Event
	lower map[string]string
}

func (c *ctx) get(field string) (any, bool) { return Field(c.ev, field) }

// Field looks up an event field, exposing the envelope's host and message as fields too.
func Field(ev *event.Event, field string) (any, bool) {
	if v, ok := ev.Fields[field]; ok {
		return v, true
	}
	switch field {
	case "host":
		return ev.Host, ev.Host != ""
	case "message":
		return ev.Message, true
	}
	return nil, false
}

func (c *ctx) fold(field, s string) string {
	if l, ok := c.lower[field]; ok {
		return l
	}
	l := strings.ToLower(s)
	c.lower[field] = l
	return l
}

func (c *ctx) message() string { return c.fold("\x00message", c.ev.Message) }

// Text renders a scalar field value the way rules compare it.
func Text(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}

func number(v any) (float64, bool) {
	switch t := v.(type) {
	case int64:
		return float64(t), true
	case float64:
		return t, true
	case string:
		f, err := strconv.ParseFloat(t, 64)
		return f, err == nil
	}
	return 0, false
}

// valueMatcher tests one scalar. folded is the lower-cased form of s.
type valueMatcher interface {
	match(v any, s, folded string) bool
}

type fieldNode struct {
	field string
	all   bool
	vals  []valueMatcher
}

func (f *fieldNode) eval(c *ctx) bool {
	raw, ok := c.get(f.field)
	if list, isList := raw.([]any); ok && isList {
		if f.all { // each wanted value may be satisfied by a different element
			for _, m := range f.vals {
				if !anyElement(list, m) {
					return false
				}
			}
			return true
		}
		for _, m := range f.vals {
			if anyElement(list, m) {
				return true
			}
		}
		return false
	}
	if !ok {
		return false
	}
	s := Text(raw)
	folded := c.fold(f.field, s)
	for _, m := range f.vals {
		if m.match(raw, s, folded) != f.all {
			return !f.all
		}
	}
	return f.all
}

func anyElement(list []any, m valueMatcher) bool {
	for _, v := range list {
		s := Text(v)
		if m.match(v, s, strings.ToLower(s)) {
			return true
		}
	}
	return false
}

type nullNode struct{ field string }

func (n nullNode) eval(c *ctx) bool { v, ok := c.get(n.field); return !ok || v == nil }

type existsNode struct {
	field string
	want  bool
}

func (n existsNode) eval(c *ctx) bool { _, ok := c.get(n.field); return ok == n.want }

type fieldRefNode struct{ a, b string }

func (n fieldRefNode) eval(c *ctx) bool {
	a, ok1 := c.get(n.a)
	b, ok2 := c.get(n.b)
	return ok1 && ok2 && strings.EqualFold(Text(a), Text(b))
}

// keywordNode searches the message and every string field.
type keywordNode struct{ p *pattern }

func (k keywordNode) eval(c *ctx) bool {
	if k.p.match(nil, c.ev.Message, c.message()) {
		return true
	}
	for name, v := range c.ev.Fields {
		if s, ok := v.(string); ok && k.p.match(nil, s, c.fold(name, s)) {
			return true
		}
		if list, ok := v.([]any); ok && anyElement(list, k.p) {
			return true
		}
	}
	return false
}

// pattern is a Sigma string split on '*'. Each part may contain single-rune wildcards.
type pattern struct {
	cased bool
	parts [][]rune // anyRune marks '?'
	lit   []string // plain text of each part, valid when !hasQ
	hasQ  bool
}

const anyRune = -1

func compilePattern(s string, cased bool) *pattern {
	if !cased {
		s = strings.ToLower(s)
	}
	p := &pattern{cased: cased, parts: [][]rune{{}}}
	rs := []rune(s)
	add := func(r rune) { i := len(p.parts) - 1; p.parts[i] = append(p.parts[i], r) }
	for i := 0; i < len(rs); i++ {
		switch r := rs[i]; {
		case r == '\\' && i+1 < len(rs) && strings.ContainsRune(`*?\`, rs[i+1]):
			i++
			add(rs[i])
		case r == '*':
			p.parts = append(p.parts, []rune{})
		case r == '?':
			p.hasQ = true
			add(anyRune)
		default:
			add(r)
		}
	}
	if !p.hasQ {
		for _, part := range p.parts {
			p.lit = append(p.lit, string(part))
		}
	}
	return p
}

func (p *pattern) match(_ any, s, folded string) bool {
	if !p.cased {
		s = folded
	}
	if !p.hasQ {
		return matchLiteral(p.lit, s)
	}
	return matchRunes(p.parts, []rune(s))
}

func matchLiteral(parts []string, s string) bool {
	last := len(parts) - 1
	if last == 0 {
		return s == parts[0]
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, part := range parts[1:last] {
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}
		s = s[i+len(part):]
	}
	return strings.HasSuffix(s, parts[last])
}

func matchRunes(parts [][]rune, s []rune) bool {
	at := func(part []rune, i int) bool {
		if i < 0 || i+len(part) > len(s) {
			return false
		}
		for j, r := range part {
			if r != anyRune && r != s[i+j] {
				return false
			}
		}
		return true
	}
	last := len(parts) - 1
	if !at(parts[0], 0) {
		return false
	}
	pos := len(parts[0])
	if last == 0 {
		return pos == len(s)
	}
	for _, part := range parts[1:last] {
		for ; !at(part, pos); pos++ {
			if pos+len(part) > len(s) {
				return false
			}
		}
		pos += len(part)
	}
	end := len(s) - len(parts[last])
	return end >= pos && at(parts[last], end)
}

// reMatcher uses Go's RE2 engine, which runs in linear time: a rule cannot cause ReDoS.
type reMatcher struct{ re *regexp.Regexp }

func (r reMatcher) match(_ any, s, _ string) bool { return r.re.MatchString(s) }

type cidrMatcher struct{ p netip.Prefix }

func (m cidrMatcher) match(_ any, s, _ string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && m.p.Contains(a.Unmap())
}

type cmpMatcher struct {
	op string
	n  float64
}

func (m cmpMatcher) match(v any, _, _ string) bool {
	x, ok := number(v)
	if !ok {
		return false
	}
	switch m.op {
	case "gt":
		return x > m.n
	case "gte":
		return x >= m.n
	case "lt":
		return x < m.n
	}
	return x <= m.n
}

// compileField compiles "Field|mod|mod": value. Unknown modifiers are errors, since
// ignoring one would silently change what a rule detects.
// target follows a YAML alias (*name) to the value it stands for.
func target(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

func compileField(key string, val *yaml.Node) (node, error) {
	val = target(val)
	seg := strings.Split(key, "|")
	field, mods := seg[0], seg[1:]
	if field == "" && !slices.Equal(mods, []string{"all"}) {
		return nil, fmt.Errorf("empty field name in %q", key)
	}
	vals := []*yaml.Node{val}
	if val.Kind == yaml.SequenceNode {
		vals = val.Content
	}
	if len(vals) == 0 {
		return nil, fmt.Errorf("%s: no values", key)
	}
	if field == "" { // keywords that must all be present
		var and andNode
		for _, v := range vals {
			if v.Kind != yaml.ScalarNode || v.Value == "" {
				return nil, fmt.Errorf("%s: keywords must be text", key)
			}
			and = append(and, keywordNode{compilePattern("*"+v.Value+"*", false)})
		}
		return and, nil
	}
	var all, cased, negate bool
	var wrap, op, flags string
	var transforms []string
	seen := map[string]bool{}
	for _, m := range mods {
		// Transforms multiply the number of patterns, so repeats would grow exponentially.
		if seen[m] {
			return nil, fmt.Errorf("%s: modifier %s repeated", key, m)
		}
		seen[m] = true
		switch m {
		case "all":
			all = true
		case "cased":
			cased = true
		case "neq":
			negate = true
		case "contains", "startswith", "endswith":
			wrap = m
		case "re", "cidr", "gt", "gte", "lt", "lte", "exists", "fieldref":
			if op != "" {
				return nil, fmt.Errorf("%s: %s cannot be combined with %s", key, op, m)
			}
			op = m
		case "i", "m", "s":
			if op != "re" {
				return nil, fmt.Errorf("%s: flag %s needs re", key, m)
			}
			flags += m
		case "windash", "base64", "base64offset", "wide", "utf16le":
			transforms = append(transforms, m)
		default:
			return nil, fmt.Errorf("%s: unsupported modifier %q", key, m)
		}
	}
	if op != "" && (wrap != "" || len(transforms) > 0) {
		return nil, fmt.Errorf("%s: %s cannot be combined with string modifiers", key, op)
	}
	fn := &fieldNode{field: field, all: all}
	var special []node
	for _, v := range vals {
		if v.Kind != yaml.ScalarNode {
			return nil, fmt.Errorf("%s: values must be scalars", key)
		}
		if v.Tag == "!!null" && op == "" {
			special = append(special, nullNode{field})
			continue
		}
		switch op {
		case "exists":
			b, err := strconv.ParseBool(v.Value)
			if err != nil {
				return nil, fmt.Errorf("%s: exists needs true or false", key)
			}
			special = append(special, existsNode{field, b})
		case "fieldref":
			special = append(special, fieldRefNode{field, v.Value})
		case "re":
			expr := v.Value
			if flags != "" {
				expr = "(?" + flags + ")" + expr
			}
			re, err := regexp.Compile(expr)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}
			fn.vals = append(fn.vals, reMatcher{re})
		case "cidr":
			p, err := netip.ParsePrefix(v.Value)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}
			fn.vals = append(fn.vals, cidrMatcher{p.Masked()})
		case "gt", "gte", "lt", "lte":
			n, err := strconv.ParseFloat(v.Value, 64)
			if err != nil {
				return nil, fmt.Errorf("%s: %q is not a number", key, v.Value)
			}
			fn.vals = append(fn.vals, cmpMatcher{op, n})
		default:
			ms, err := stringMatchers(v.Value, wrap, transforms, cased)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}
			if len(ms) > 1 && all { // variants of one value are alternatives
				special = append(special, &fieldNode{field: field, vals: ms})
			} else {
				fn.vals = append(fn.vals, ms...)
			}
		}
	}
	kids := special
	if len(fn.vals) > 0 {
		kids = append(kids, fn)
	}
	var out node
	switch {
	case len(kids) == 1:
		out = kids[0]
	case all:
		out = andNode(kids)
	default:
		out = orNode(kids)
	}
	if negate {
		out = notNode{out}
	}
	return out, nil
}

func stringMatchers(v, wrap string, transforms []string, cased bool) ([]valueMatcher, error) {
	vals := []string{v}
	literal := false
	for _, t := range transforms {
		var next []string
		for _, s := range vals {
			switch t {
			case "windash":
				next = append(next, windash(s)...)
			case "wide", "utf16le":
				next, literal = append(next, utf16le(s)), true
			case "base64":
				next, literal, cased = append(next, base64.StdEncoding.EncodeToString([]byte(s))), true, true
			case "base64offset":
				enc, err := base64Offsets(s)
				if err != nil {
					return nil, err
				}
				next, literal, cased = append(next, enc...), true, true
			}
		}
		vals = next
	}
	out := make([]valueMatcher, len(vals))
	for i, s := range vals {
		if literal {
			s = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`).Replace(s)
		}
		if wrap == "contains" || wrap == "endswith" {
			s = "*" + s
		}
		if wrap == "contains" || wrap == "startswith" {
			// A trailing backslash would otherwise escape the wildcard we append.
			if trailingBackslashes(s)%2 == 1 {
				s += `\`
			}
			s += "*"
		}
		out[i] = compilePattern(s, cased)
	}
	return out, nil
}

func trailingBackslashes(s string) int { return len(s) - len(strings.TrimRight(s, `\`)) }

// windash expands a leading option dash into the characters Windows tools also accept.
func windash(s string) []string {
	for i, r := range s {
		if (r == '-' || r == '/') && (i == 0 || s[i-1] == ' ') {
			out := make([]string, 0, 5)
			for _, d := range []string{"-", "/", "\u2013", "\u2014", "\u2015"} {
				out = append(out, s[:i]+d+s[i+utf8.RuneLen(r):])
			}
			return out
		}
	}
	return []string{s}
}

func utf16le(s string) string {
	b := make([]byte, 0, len(s)*2)
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u), byte(u>>8))
	}
	return string(b)
}

// base64Offsets returns the three encodings a substring can have depending on its
// alignment, trimmed of the characters that also depend on neighbouring bytes.
func base64Offsets(s string) ([]string, error) {
	if len(s) < 3 {
		return nil, errors.New("base64offset needs at least 3 bytes")
	}
	start := [3]int{0, 2, 3}
	end := [3]int{0, 3, 2}
	out := make([]string, 3)
	for i := range 3 {
		enc := base64.StdEncoding.EncodeToString(append(make([]byte, i), s...))
		out[i] = enc[start[i] : len(enc)-end[(len(s)+i)%3]]
	}
	return out, nil
}
