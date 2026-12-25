// Package evtx reads Windows event log files. The files may come from a compromised machine,
// so every offset and length in them is checked before use.
package evtx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"iter"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	headerSize = 4096
	chunkSize  = 65536
	firstEntry = 512
	maxDepth   = 32
	maxTokens  = 20_000 // per record; templates can refer to each other, so size alone is no limit
)

var (
	ErrFormat  = errors.New("not a Windows event log file")
	errBroken  = errors.New("damaged record")
	errTooDeep = errors.New("record is nested too deeply or too large")
)

// Record is one event. System holds the values every event has, Data the ones specific to it.
type Record struct {
	ID     uint64
	Time   time.Time
	System map[string]any
	Data   map[string]any
}

// Read yields all records. A damaged record is reported and skipped; reading goes on after it.
func Read(r io.Reader) iter.Seq2[Record, error] {
	return func(yield func(Record, error) bool) {
		head := make([]byte, headerSize)
		if _, err := io.ReadFull(r, head); err != nil || !bytes.HasPrefix(head, []byte("ElfFile\x00")) {
			yield(Record{}, ErrFormat)
			return
		}
		buf := make([]byte, chunkSize)
		for {
			n, err := io.ReadFull(r, buf)
			if n == 0 {
				if !errors.Is(err, io.EOF) {
					yield(Record{}, err)
				}
				return
			}
			if n > firstEntry && bytes.HasPrefix(buf, []byte("ElfChnk\x00")) && !chunk(buf[:n], yield) {
				return
			}
			if err != nil {
				if !errors.Is(err, io.ErrUnexpectedEOF) {
					yield(Record{}, err)
				}
				return
			}
		}
	}
}

func chunk(b []byte, yield func(Record, error) bool) bool {
	free := min(int(binary.LittleEndian.Uint32(b[0x30:])), len(b))
	for at := firstEntry; at+28 <= free && binary.LittleEndian.Uint32(b[at:]) == 0x2a2a; {
		size := int(binary.LittleEndian.Uint32(b[at+4:]))
		if size < 28 || size > len(b)-at {
			return yield(Record{}, errBroken) // the next record cannot be found
		}
		rec := Record{ID: binary.LittleEndian.Uint64(b[at+8:]), Time: filetime(binary.LittleEndian.Uint64(b[at+16:]))}
		p := parser{b: b}
		root := &node{}
		err := p.content(at+24, at+size-4, nil, false, root, 0)
		if err != nil {
			err = fmt.Errorf("record %d: %w", rec.ID, err)
		}
		rec.fill(root)
		if !yield(rec, err) {
			return false
		}
		at += size
	}
	return true
}

func filetime(v uint64) time.Time {
	const last = 2650467743999999999 // the end of the year 9999, in 100 ns steps since 1601
	if v > last {
		return time.Time{}
	}
	return time.Unix(int64(v/1e7)-11644473600, int64(v%1e7)*100).UTC()
}

type attr struct {
	name string
	vals []any
}

type node struct {
	name  string
	attrs []attr
	vals  []any
	kids  []*node
}

// value joins the parts of an element or attribute. A single part keeps its type.
func value(vals []any) any {
	switch len(vals) {
	case 0:
		return nil
	case 1:
		return vals[0]
	}
	var b strings.Builder
	for _, v := range vals {
		fmt.Fprint(&b, v)
	}
	return b.String()
}

func (n *node) child(name string) *node {
	for _, k := range n.kids {
		if k.name == name {
			return k
		}
	}
	return &node{}
}

func (n *node) attr(name string) any {
	for _, a := range n.attrs {
		if a.name == name {
			return value(a.vals)
		}
	}
	return nil
}

func (r *Record) fill(root *node) {
	r.System, r.Data = map[string]any{}, map[string]any{}
	ev := root.child("Event")
	for _, k := range ev.child("System").kids {
		if v := value(k.vals); v != nil {
			r.System[k.name] = v
		}
		for _, a := range k.attrs {
			if v := value(a.vals); v != nil {
				r.System[k.name+"_"+a.name] = v
			}
		}
	}
	if s, ok := r.System["TimeCreated_SystemTime"].(string); ok {
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			r.Time = t
		}
	}
	var unnamed []any
	for _, k := range ev.child("EventData").kids {
		v := value(k.vals)
		if v == nil {
			continue
		}
		if name, ok := k.attr("Name").(string); ok && name != "" {
			r.Data[name] = v
		} else if list, ok := v.([]any); ok {
			unnamed = append(unnamed, list...)
		} else if k.name == "Data" {
			unnamed = append(unnamed, v)
		} else {
			r.Data[k.name] = v
		}
	}
	if len(unnamed) > 0 {
		r.Data["Data"] = unnamed
	}
	var leaves func(n *node, depth int)
	leaves = func(n *node, depth int) {
		for _, k := range n.kids {
			if v := value(k.vals); v != nil && depth > 0 {
				if _, taken := r.Data[k.name]; !taken {
					r.Data[k.name] = v
				}
			}
			leaves(k, depth+1)
		}
	}
	leaves(ev.child("UserData"), 0)
}

// parser reads the binary XML of one chunk. Records share names and templates within it.
type parser struct {
	b      []byte
	tokens int
}

func (p *parser) u16(at int) (int, bool) {
	if at < 0 || at+2 > len(p.b) {
		return 0, false
	}
	return int(binary.LittleEndian.Uint16(p.b[at:])), true
}

func (p *parser) u32(at int) (int, bool) {
	if at < 0 || at+4 > len(p.b) {
		return 0, false
	}
	return int(binary.LittleEndian.Uint32(p.b[at:])), true
}

// text reads a UTF-16 string with its length in front and returns where it ends.
func (p *parser) text(at int) (string, int, bool) {
	n, ok := p.u16(at)
	if !ok || at+2+2*n > len(p.b) {
		return "", 0, false
	}
	return wide(p.b[at+2 : at+2+2*n]), at + 2 + 2*n, true
}

// name follows the offset stored at a position. The name itself is written right there the
// first time it is used in a chunk, and only referred to afterwards.
func (p *parser) name(at int) (string, int, bool) {
	off, ok := p.u32(at)
	if !ok {
		return "", 0, false
	}
	s, end, ok := p.text(off + 6)
	if off == at+4 {
		return s, end + 2, ok
	}
	return s, at + 4, ok
}

// sub is a value that a template refers to by number.
type sub struct {
	kind     byte
	from, to int
}

// content reads tokens into root. Start tags inside a template carry two more bytes than those
// written directly into a record, which is what tools do that filter and save a log again.
func (p *parser) content(at, end int, subs []sub, inTemplate bool, root *node, depth int) error {
	if depth > maxDepth {
		return errTooDeep
	}
	end = min(end, len(p.b))
	stack := []*node{root}
	inTag := false // attributes belong to the start tag only
	add := func(v any) {
		if v == nil {
			return
		}
		top := stack[len(stack)-1]
		if n := len(top.attrs); inTag && n > 0 {
			top.attrs[n-1].vals = append(top.attrs[n-1].vals, v)
		} else {
			top.vals = append(top.vals, v)
		}
	}
	for at < end {
		if p.tokens++; p.tokens > maxTokens {
			return errTooDeep
		}
		tok := p.b[at]
		at++
		var ok bool
		var s string
		switch tok &^ 0x40 {
		case 0x00:
			return nil
		case 0x01: // <name
			if inTemplate {
				at += 2
			}
			if s, at, ok = p.name(at + 4); !ok || len(stack) > maxDepth {
				return errBroken
			}
			if tok&0x40 != 0 {
				at += 4
			}
			n := &node{name: s}
			top := stack[len(stack)-1]
			top.kids = append(top.kids, n)
			stack, inTag = append(stack, n), true
		case 0x02: // >
			inTag = false
		case 0x03, 0x04: // /> and </name>
			if inTag = false; len(stack) == 1 {
				return errBroken
			}
			stack = stack[:len(stack)-1]
		case 0x05:
			if s, at, ok = p.text(at + 1); !ok {
				return errBroken
			}
			add(s)
		case 0x06:
			if s, at, ok = p.name(at); !ok {
				return errBroken
			}
			top := stack[len(stack)-1]
			top.attrs = append(top.attrs, attr{name: s})
			inTag = true
		case 0x07:
			if s, at, ok = p.text(at); !ok {
				return errBroken
			}
			add(s)
		case 0x08:
			c, ok := p.u16(at)
			if !ok {
				return errBroken
			}
			add(string(rune(c)))
			at += 2
		case 0x09:
			if s, at, ok = p.name(at); !ok {
				return errBroken
			}
			add(entity(s))
		case 0x0a:
			if _, at, ok = p.name(at); !ok {
				return errBroken
			}
		case 0x0b:
			if _, at, ok = p.text(at); !ok {
				return errBroken
			}
		case 0x0c:
			next, err := p.template(at, end, stack[len(stack)-1], depth)
			if err != nil {
				return err
			}
			at = next
		case 0x0d, 0x0e:
			i, ok := p.u16(at)
			if !ok {
				return errBroken
			}
			at += 3
			if i >= len(subs) {
				continue
			}
			if v := subs[i]; v.kind == 0x21 {
				if err := p.content(v.from, v.to, nil, false, stack[len(stack)-1], depth+1); err != nil {
					return err
				}
			} else {
				add(decode(v.kind, p.b[v.from:v.to]))
			}
		case 0x0f:
			at += 3
		default:
			return errBroken
		}
	}
	return nil
}

// template reads a reference to a template and the values to fill it with.
func (p *parser) template(at, end int, into *node, depth int) (int, error) {
	def, ok := p.u32(at + 5)
	size, ok2 := p.u32(def + 20)
	if !ok || !ok2 || size > len(p.b)-def-24 {
		return 0, errBroken
	}
	if at += 9; def == at { // written here because this is its first use
		at += 24 + size
	}
	count, ok := p.u32(at)
	if at += 4; !ok || count > (len(p.b)-at)/4 {
		return 0, errBroken
	}
	subs, from := make([]sub, count), at+4*count
	for i := range subs {
		n := int(binary.LittleEndian.Uint16(p.b[at+4*i:]))
		subs[i] = sub{p.b[at+4*i+2], from, from + n}
		if from += n; from > end {
			return 0, errBroken
		}
	}
	return from, p.content(def+24, def+24+size, subs, true, into, depth+1)
}

func entity(name string) string {
	switch name {
	case "lt":
		return "<"
	case "gt":
		return ">"
	case "amp":
		return "&"
	case "quot":
		return `"`
	case "apos":
		return "'"
	}
	return "&" + name + ";"
}

func wide(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return strings.TrimRight(string(utf16.Decode(u)), "\x00")
}

// width is the size of one array element.
var width = map[byte]int{3: 1, 4: 1, 5: 2, 6: 2, 7: 4, 8: 4, 9: 8, 10: 8, 11: 4, 12: 8, 13: 4, 15: 16, 17: 8, 18: 16, 20: 4, 21: 8}

// decode renders a value the way Windows shows it. Numbers stay numbers.
func decode(kind byte, b []byte) any {
	if kind&0x80 != 0 {
		var out []any
		if kind &^= 0x80; kind == 1 {
			for _, s := range strings.Split(wide(b), "\x00") {
				out = append(out, s)
			}
			return out
		}
		w := width[kind]
		if w == 0 {
			return hex(b)
		}
		for ; len(b) >= w; b = b[w:] {
			out = append(out, decode(kind, b[:w]))
		}
		return out
	}
	if w := width[kind]; w > 0 && len(b) != w {
		return nil
	}
	le := binary.LittleEndian
	switch kind {
	case 0:
		return nil
	case 1:
		return wide(b)
	case 2:
		return strings.TrimRight(strings.ToValidUTF8(string(b), "\uFFFD"), "\x00")
	case 3:
		return int64(int8(b[0]))
	case 4:
		return int64(b[0])
	case 5:
		return int64(int16(le.Uint16(b)))
	case 6:
		return int64(le.Uint16(b))
	case 7:
		return int64(int32(le.Uint32(b)))
	case 8:
		return int64(le.Uint32(b))
	case 9:
		return int64(le.Uint64(b))
	case 10:
		if v := le.Uint64(b); v > math.MaxInt64 {
			return strconv.FormatUint(v, 10)
		} else {
			return int64(v)
		}
	case 11:
		return finite(float64(math.Float32frombits(le.Uint32(b))))
	case 12:
		return finite(math.Float64frombits(le.Uint64(b)))
	case 13:
		return strconv.FormatBool(le.Uint32(b) != 0)
	case 15:
		return fmt.Sprintf("{%08X-%04X-%04X-%X-%X}", le.Uint32(b), le.Uint16(b[4:]), le.Uint16(b[6:]), b[8:10], b[10:16])
	case 16, 20, 21:
		var v uint64
		for i, x := range b[:min(len(b), 8)] {
			v |= uint64(x) << (8 * i)
		}
		return "0x" + strconv.FormatUint(v, 16)
	case 17:
		if t := filetime(le.Uint64(b)); !t.IsZero() {
			return t.Format(time.RFC3339Nano)
		}
		return nil
	case 18:
		f := func(i int) int { return int(le.Uint16(b[2*i:])) }
		return time.Date(f(0), time.Month(f(1)), f(3), f(4), f(5), f(6), f(7)*1e6, time.UTC).Format(time.RFC3339Nano)
	case 19:
		return sid(b)
	}
	return hex(b)
}

func hex(b []byte) any { return fmt.Sprintf("%X", b) }

func finite(f float64) any {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Sprint(f) // JSON has no such numbers
	}
	return f
}

func sid(b []byte) any {
	if len(b) < 8 || len(b) != 8+4*int(b[1]) {
		return hex(b)
	}
	var auth uint64
	for _, x := range b[2:8] {
		auth = auth<<8 | uint64(x)
	}
	s := fmt.Sprintf("S-%d-%d", b[0], auth)
	for i := 8; i < len(b); i += 4 {
		s += "-" + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[i:])), 10)
	}
	return s
}
