// Package query compiles the search language into a parameterized SQL condition.
//
//	outcome:failure src_ip:203.0.113.* -user:root
//	(sc-status>=500 OR "connection reset") AND host:web1
//
// User input only ever reaches SQL as a bound argument, field names included.
package query

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const (
	maxLength = 2000
	maxTerms  = 50
	maxDepth  = 20
)

// Filter is a SQL boolean expression with its arguments.
type Filter struct {
	SQL  string
	Args []any
}

// columns are stored outside the JSON document; everything else is looked up inside it.
var columns = map[string]bool{"host": true, "product": true, "service": true, "category": true,
	"message": true, "id": true, "src_ip": true, "user": true}

var fieldName = regexp.MustCompile(`^[A-Za-z_@][A-Za-z0-9_.@-]*$`)

type token struct {
	kind  byte // '(' ')' 'w' word, 'o' operator keyword, '-' negation
	field string
	op    string
	val   string
	quote bool
}

// Compile parses q. An empty query matches everything.
func Compile(q string) (Filter, error) {
	if len(q) > maxLength {
		return Filter{}, errors.New("query is too long")
	}
	toks, err := lex(q)
	if err != nil {
		return Filter{}, err
	}
	if len(toks) == 0 {
		return Filter{SQL: "1"}, nil
	}
	p := &parser{toks: toks}
	sql, err := p.or()
	if err != nil {
		return Filter{}, err
	}
	if p.pos < len(toks) {
		return Filter{}, errors.New("unexpected )")
	}
	return Filter{sql, p.args}, nil
}

func lex(q string) ([]token, error) {
	var out []token
	rs := []rune(q)
	quoted := func(i int) (string, int, error) {
		var b strings.Builder
		for i++; i < len(rs); i++ {
			switch {
			case rs[i] == '\\' && i+1 < len(rs):
				i++
				b.WriteRune(rs[i])
			case rs[i] == '"':
				return b.String(), i + 1, nil
			default:
				b.WriteRune(rs[i])
			}
		}
		return "", 0, errors.New("unterminated quote")
	}
	stop := func(r rune) bool { return strings.ContainsRune(" \t\r\n()", r) }
	for i := 0; i < len(rs); {
		r := rs[i]
		switch {
		case r == '(' || r == ')':
			out = append(out, token{kind: byte(r)})
			i++
		case stop(r):
			i++
		case r == '-' && i+1 < len(rs) && (rs[i+1] == '(' || !stop(rs[i+1])):
			out = append(out, token{kind: '-'})
			i++
		case r == '"':
			s, next, err := quoted(i)
			if err != nil {
				return nil, err
			}
			out, i = append(out, token{kind: 'w', val: s, quote: true}), next
		default:
			start := i
			for i < len(rs) && !stop(rs[i]) && !strings.ContainsRune(`:=<>"`, rs[i]) {
				i++
			}
			word := string(rs[start:i])
			if i < len(rs) && strings.ContainsRune(":=<>", rs[i]) && fieldName.MatchString(word) && !location(rs[i:]) {
				t := token{kind: 'w', field: word, op: string(rs[i])}
				i++
				if (t.op == "<" || t.op == ">") && i < len(rs) && rs[i] == '=' {
					t.op += "="
					i++
				}
				if i < len(rs) && rs[i] == '"' {
					s, next, err := quoted(i)
					if err != nil {
						return nil, err
					}
					t.val, t.quote, i = s, true, next
				} else {
					start = i
					for i < len(rs) && !stop(rs[i]) {
						i++
					}
					t.val = string(rs[start:i])
				}
				if t.val == "" && !t.quote {
					return nil, fmt.Errorf("missing value for %s", word)
				}
				out = append(out, t)
				continue
			}
			for i < len(rs) && !stop(rs[i]) {
				i++
			}
			word = string(rs[start:i])
			switch word {
			case "AND", "OR", "NOT":
				out = append(out, token{kind: 'o', val: word})
			default:
				out = append(out, token{kind: 'w', val: word})
			}
		}
	}
	return out, nil
}

// location reports whether a word goes on like C:\Windows or https://example.com, which is
// text to look for and not a field with a value.
func location(rest []rune) bool {
	return len(rest) > 1 && rest[0] == ':' && (rest[1] == '\\' || len(rest) > 2 && rest[1] == '/' && rest[2] == '/')
}

type parser struct {
	toks  []token
	pos   int
	depth int
	terms int
	args  []any
}

func (p *parser) keyword(w string) bool {
	if p.pos < len(p.toks) && p.toks[p.pos].kind == 'o' && p.toks[p.pos].val == w {
		p.pos++
		return true
	}
	return false
}

func (p *parser) or() (string, error) {
	if p.depth++; p.depth > maxDepth {
		return "", errors.New("query is nested too deeply")
	}
	defer func() { p.depth-- }()
	out, err := p.and()
	for err == nil && p.keyword("OR") {
		var next string
		next, err = p.and()
		out = "(" + out + " OR " + next + ")"
	}
	return out, err
}

func (p *parser) and() (string, error) {
	out, err := p.unary()
	for err == nil {
		explicit := p.keyword("AND")
		if !explicit && (p.pos >= len(p.toks) || p.toks[p.pos].kind == ')' ||
			p.toks[p.pos].kind == 'o' && p.toks[p.pos].val == "OR") {
			break
		}
		var next string
		next, err = p.unary()
		out = "(" + out + " AND " + next + ")"
	}
	return out, err
}

func (p *parser) unary() (string, error) {
	negate := false
	for p.pos < len(p.toks) && (p.toks[p.pos].kind == '-' || p.toks[p.pos].kind == 'o' && p.toks[p.pos].val == "NOT") {
		negate = !negate
		p.pos++
	}
	if p.pos >= len(p.toks) {
		return "", errors.New("query ends unexpectedly")
	}
	t := p.toks[p.pos]
	p.pos++
	var out string
	var err error
	switch t.kind {
	case '(':
		if out, err = p.or(); err != nil {
			return "", err
		}
		if p.pos >= len(p.toks) || p.toks[p.pos].kind != ')' {
			return "", errors.New("missing )")
		}
		p.pos++
	case 'w':
		if p.terms++; p.terms > maxTerms {
			return "", errors.New("query has too many terms")
		}
		if out, err = p.term(t); err != nil {
			return "", err
		}
	default:
		return "", errors.New("operator is missing an operand")
	}
	if negate {
		// A missing field compares as NULL; it must count as "not equal" here.
		out = "NOT COALESCE(" + out + ", 0)"
	}
	return out, nil
}

// inList compares each value of a field that holds several, such as the addresses in a DNS answer.
const inList = "json_type(fields, ?)='array' AND EXISTS (SELECT 1 FROM json_each(fields, ?) WHERE CAST(value AS TEXT)"

// in_net is a function that the store adds to SQLite: is this address part of that network?
const inNet = "json_type(fields, ?)='array' AND EXISTS (SELECT 1 FROM json_each(fields, ?) WHERE in_net(value, ?))"

func (p *parser) term(t token) (string, error) {
	if t.field == "" {
		// Fields are stored as JSON, where a quote, a backslash or "<" is written differently.
		inside, _ := json.Marshal(t.val)
		p.args = append(p.args, "%"+escapeLike(t.val)+"%", "%"+escapeLike(string(inside[1:len(inside)-1]))+"%")
		return `(message LIKE ? ESCAPE '\' OR fields LIKE ? ESCAPE '\')`, nil
	}
	expr, text := t.field, t.field
	path := `$."` + t.field + `"`
	inJSON := !columns[t.field]
	if inJSON {
		expr, text = "json_extract(fields, ?)", "CAST(json_extract(fields, ?) AS TEXT)"
		p.args = append(p.args, path)
	}
	switch {
	case t.op != ":" && t.op != "=":
		n, err := strconv.ParseFloat(t.val, 64)
		if err != nil {
			return "", fmt.Errorf("%s%s needs a number", t.field, t.op)
		}
		p.args = append(p.args, n)
		if inJSON { // numbers are stored as JSON numbers; text never satisfies a comparison
			p.args = append(p.args, path)
			return "(" + expr + " " + t.op + " ? AND json_type(fields, ?) IN ('integer','real'))", nil
		}
		return "", fmt.Errorf("%s is not numeric", t.field)
	case !t.quote && t.val == "*":
		return "(" + expr + " IS NOT NULL)", nil
	case !t.quote && strings.Contains(t.val, "*"):
		pat := strings.ReplaceAll(escapeLike(t.val), "*", "%")
		p.args = append(p.args, pat)
		if inJSON {
			p.args = append(p.args, path, path, pat)
			return "(" + text + ` LIKE ? ESCAPE '\' OR ` + inList + ` LIKE ? ESCAPE '\'))`, nil
		}
		return "(" + text + ` LIKE ? ESCAPE '\')`, nil
	case inJSON && !t.quote && (t.val == "true" || t.val == "false"):
		p.args = append(p.args, t.val, path, t.val)
		return "(" + text + " = ? COLLATE NOCASE OR json_type(fields, ?) = ?)", nil
	}
	if net, err := netip.ParsePrefix(t.val); err == nil && !t.quote && t.field != "message" {
		p.args = append(p.args, t.val, net.String())
		if inJSON {
			p.args = append(p.args[:len(p.args)-2], t.val, path, net.String(), path, path, net.String())
			return "(" + text + " = ? OR in_net(" + text + ", ?) OR " + inNet + ")", nil
		}
		return "(" + text + " = ? OR in_net(" + text + ", ?))", nil
	}
	p.args = append(p.args, t.val)
	if inJSON {
		p.args = append(p.args, path, path, t.val)
		return "(" + text + " = ? COLLATE NOCASE OR " + inList + " = ? COLLATE NOCASE))", nil
	}
	return "(" + text + " = ? COLLATE NOCASE)", nil
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
