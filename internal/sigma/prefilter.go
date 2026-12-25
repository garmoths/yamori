package sigma

import (
	"math/bits"
	"slices"
	"strings"

	"yamori/internal/event"
)

// With thousands of rules for one log source, asking each of them about every event is slow.
// Most rules can only match when some text is present, so each is filed under four bytes of
// that text. An event is read once, and only the rules whose bytes occur in it are evaluated.

const gramLen = 4

type gram uint32

// anyText stands for the message and every field, which is where keywords are searched.
const anyText = "\x00any"

func gramAt(s string, i int) gram {
	return gram(s[i]) | gram(s[i+1])<<8 | gram(s[i+2])<<16 | gram(s[i+3])<<24
}

// bucket holds the rules of one log source.
type bucket struct {
	rules  []*Rule
	always []uint64 // bit per rule that has no such text
	fields []fieldIndex
}

type fieldIndex struct {
	name  string
	seen  [1024]uint64 // quick test that rejects nearly all positions
	rules map[gram][]int32
}

func foldText(v any) string { return strings.ToLower(Text(v)) }

func (g gram) slot() (word int, bit uint64) {
	h := uint32(g) * 2654435761 >> 16
	return int(h >> 6), 1 << (h & 63)
}

func (f *fieldIndex) scan(s string, hits []uint64) {
	for i := 0; i+gramLen <= len(s); i++ {
		g := gramAt(s, i)
		if w, b := g.slot(); f.seen[w]&b != 0 {
			for _, r := range f.rules[g] {
				hits[r>>6] |= 1 << (r & 63)
			}
		}
	}
}

func (f *fieldIndex) scanValue(c *ctx, name string, v any, hits []uint64) {
	if list, ok := v.([]any); ok {
		for _, x := range list {
			f.scan(foldText(x), hits)
		}
		return
	}
	f.scan(c.fold(name, Text(v)), hits)
}

func newBucket(rules []*Rule, common map[gram]int) *bucket {
	b := &bucket{rules: rules, always: make([]uint64, len(rules)/64+1)}
	at := map[string]int{}
	for i, r := range rules {
		needs, _, ok := required(r.expr, common)
		if !ok {
			b.always[i>>6] |= 1 << (i & 63)
			continue
		}
		for _, n := range needs {
			j, known := at[n.field]
			if !known {
				j = len(b.fields)
				at[n.field] = j
				b.fields = append(b.fields, fieldIndex{name: n.field, rules: map[gram][]int32{}})
			}
			f := &b.fields[j]
			w, bit := n.g.slot()
			f.seen[w] |= bit
			f.rules[n.g] = append(f.rules[n.g], int32(i))
		}
	}
	return b
}

// match appends the rules that fire, in the order in which they were loaded.
func (b *bucket) match(c *ctx, out []*Rule) []*Rule {
	hits := append(make([]uint64, 0, 32), b.always...)
	for i := range b.fields {
		f := &b.fields[i]
		if f.name == anyText {
			f.scan(c.message(), hits)
			for name, v := range c.ev.Fields {
				switch v.(type) {
				case string, []any:
					f.scanValue(c, name, v, hits)
				}
			}
		} else if v, ok := c.get(f.name); ok {
			f.scanValue(c, f.name, v, hits)
		}
	}
	for w, set := range hits {
		for ; set != 0; set &= set - 1 {
			if r := b.rules[w<<6+bits.TrailingZeros64(set)]; r.expr.eval(c) {
				out = append(out, r)
			}
		}
	}
	return out
}

// need says that a field must contain these bytes in its lower-cased text.
type need struct {
	field string
	g     gram
}

// required returns needs of which at least one holds whenever n matches, and how often their
// bytes occur in rules, which is a guess at how often they occur in events. ok is false when
// n can match without any particular text.
func required(n node, common map[gram]int) (needs []need, cost int, ok bool) {
	switch n := n.(type) {
	case andNode: // any part will do, so take the rarest
		for _, k := range n {
			if ks, c, found := required(k, common); found && (!ok || c < cost) {
				needs, cost, ok = ks, c, true
			}
		}
		return needs, cost, ok
	case orNode: // each alternative must have one
		for _, k := range n {
			ks, c, found := required(k, common)
			if !found {
				return nil, 0, false
			}
			needs, cost = append(needs, ks...), cost+c
		}
		return needs, cost, len(n) > 0
	case atLeast: // of any len-n+1 parts, at least one must match
		type part struct {
			needs []need
			cost  int
		}
		var parts []part
		for _, k := range n.kids {
			if ks, c, found := required(k, common); found {
				parts = append(parts, part{ks, c})
			}
		}
		enough := len(n.kids) - n.n + 1
		if n.n < 1 || enough < 1 || len(parts) < enough {
			return nil, 0, false
		}
		slices.SortStableFunc(parts, func(a, b part) int { return a.cost - b.cost })
		for _, p := range parts[:enough] {
			needs, cost = append(needs, p.needs...), cost+p.cost
		}
		return needs, cost, true
	case keywordNode:
		if g, c, found := n.p.rarest(common); found {
			return []need{{anyText, g}}, c, true
		}
		return nil, 0, false
	case *fieldNode:
		for _, m := range n.vals {
			p, isText := m.(*pattern)
			if !isText {
				if n.all {
					continue
				}
				return nil, 0, false
			}
			g, c, found := p.rarest(common)
			switch {
			case n.all && found && (!ok || c < cost):
				needs, cost, ok = []need{{n.field, g}}, c, true
			case !n.all && !found:
				return nil, 0, false
			case !n.all:
				needs, cost, ok = append(needs, need{n.field, g}), cost+c, true
			}
		}
		return needs, cost, ok
	}
	return nil, 0, false // negations, null, regular expressions, numbers
}

// grams calls f for every four bytes that must appear next to each other.
func (p *pattern) grams(f func(gram)) {
	for _, part := range p.parts {
		start := 0
		for i := 0; i <= len(part); i++ {
			if i < len(part) && part[i] != anyRune {
				continue
			}
			s := string(part[start:i])
			if p.cased { // the event is searched in lower case
				s = foldText(s)
			}
			for j := 0; j+gramLen <= len(s); j++ {
				f(gramAt(s, j))
			}
			start = i + 1
		}
	}
}

func (p *pattern) rarest(common map[gram]int) (best gram, cost int, ok bool) {
	p.grams(func(g gram) {
		if c := common[g]; !ok || c < cost {
			best, cost, ok = g, c, true
		}
	})
	return best, cost, ok
}

// countGrams adds the bytes of every text in n.
func countGrams(n node, common map[gram]int) {
	switch n := n.(type) {
	case andNode:
		for _, k := range n {
			countGrams(k, common)
		}
	case orNode:
		for _, k := range n {
			countGrams(k, common)
		}
	case atLeast:
		for _, k := range n.kids {
			countGrams(k, common)
		}
	case notNode:
		countGrams(n.n, common)
	case keywordNode:
		n.p.grams(func(g gram) { common[g]++ })
	case *fieldNode:
		for _, m := range n.vals {
			if p, ok := m.(*pattern); ok {
				p.grams(func(g gram) { common[g]++ })
			}
		}
	}
}

// buildIndex groups rules by log source.
func buildIndex(rules []*Rule, off map[string]bool) map[event.LogSource]*bucket {
	common, groups := map[gram]int{}, map[event.LogSource][]*Rule{}
	for _, r := range rules {
		if off[r.ID] {
			continue
		}
		countGrams(r.expr, common)
		k := lowerSource(r.LogSource)
		groups[k] = append(groups[k], r)
	}
	index := make(map[event.LogSource]*bucket, len(groups))
	for k, rs := range groups {
		index[k] = newBucket(rs, common)
	}
	return index
}
