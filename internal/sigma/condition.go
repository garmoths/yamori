package sigma

import (
	"errors"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
)

// node is a compiled boolean expression.
type node interface{ eval(*ctx) bool }

type andNode []node
type orNode []node
type notNode struct{ n node }
type atLeast struct {
	n    int
	kids []node
}

func (a andNode) eval(c *ctx) bool {
	for _, n := range a {
		if !n.eval(c) {
			return false
		}
	}
	return true
}

func (o orNode) eval(c *ctx) bool {
	for _, n := range o {
		if n.eval(c) {
			return true
		}
	}
	return false
}

func (n notNode) eval(c *ctx) bool { return !n.n.eval(c) }

func (a atLeast) eval(c *ctx) bool {
	hit := 0
	for _, n := range a.kids {
		if n.eval(c) {
			if hit++; hit >= a.n {
				return true
			}
		}
	}
	return false
}

const maxConditionDepth = 64

type condParser struct {
	toks  []string
	pos   int
	depth int
	sels  map[string]node
}

// parseCondition compiles a condition such as "selection and not 1 of filter_*".
// Precedence from tightest to loosest is: not, and, or.
func parseCondition(s string, sels map[string]node) (node, error) {
	s = strings.NewReplacer("(", " ( ", ")", " ) ").Replace(s)
	p := &condParser{toks: strings.Fields(s), sels: sels}
	if len(p.toks) == 0 {
		return nil, errors.New("empty condition")
	}
	n, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("unexpected %q in condition", p.toks[p.pos])
	}
	return n, nil
}

func (p *condParser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *condParser) accept(word string) bool {
	if strings.EqualFold(p.peek(), word) {
		p.pos++
		return true
	}
	return false
}

func (p *condParser) or() (node, error) {
	if p.depth++; p.depth > maxConditionDepth {
		return nil, errors.New("condition nested too deeply")
	}
	defer func() { p.depth-- }()
	kids, err := p.list("or", func() (node, error) { return p.list("and", p.not) })
	return kids, err
}

func (p *condParser) list(op string, next func() (node, error)) (node, error) {
	first, err := next()
	if err != nil {
		return nil, err
	}
	kids := []node{first}
	for p.accept(op) {
		n, err := next()
		if err != nil {
			return nil, err
		}
		kids = append(kids, n)
	}
	if len(kids) == 1 {
		return first, nil
	}
	if op == "and" {
		return andNode(kids), nil
	}
	return orNode(kids), nil
}

func (p *condParser) not() (node, error) {
	negate := false
	for p.accept("not") {
		negate = !negate
	}
	n, err := p.primary()
	if err == nil && negate {
		n = notNode{n}
	}
	return n, err
}

func (p *condParser) primary() (node, error) {
	tok := p.peek()
	if tok == "" {
		return nil, errors.New("condition ends unexpectedly")
	}
	p.pos++
	if tok == "(" {
		n, err := p.or()
		if err != nil {
			return nil, err
		}
		if !p.accept(")") {
			return nil, errors.New("missing ) in condition")
		}
		return n, nil
	}
	if strings.EqualFold(p.peek(), "of") {
		p.pos++
		return p.quantified(tok)
	}
	n, ok := p.sels[tok]
	if !ok {
		return nil, fmt.Errorf("condition refers to unknown selection %q", tok)
	}
	return n, nil
}

func (p *condParser) quantified(count string) (node, error) {
	pattern := p.peek()
	if pattern == "" {
		return nil, errors.New("missing pattern after of")
	}
	p.pos++
	var names []string
	for name := range p.sels {
		if strings.EqualFold(pattern, "them") {
			if !strings.HasPrefix(name, "_") {
				names = append(names, name)
			}
		} else if ok, err := path.Match(pattern, name); err != nil {
			return nil, fmt.Errorf("bad pattern %q", pattern)
		} else if ok {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("pattern %q matches no selection", pattern)
	}
	sort.Strings(names)
	kids := make([]node, len(names))
	for i, name := range names {
		kids[i] = p.sels[name]
	}
	if strings.EqualFold(count, "all") {
		return andNode(kids), nil
	}
	if strings.EqualFold(count, "any") {
		return orNode(kids), nil
	}
	n, err := strconv.Atoi(count)
	if err != nil || n < 1 || n > len(kids) {
		return nil, fmt.Errorf("invalid quantifier %q for %d selections", count, len(kids))
	}
	return atLeast{n, kids}, nil
}
