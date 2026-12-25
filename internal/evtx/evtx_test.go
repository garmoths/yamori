package evtx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"unicode/utf16"
)

// file builds a log with one chunk. Every record after the first refers to the template and
// the names that the first one defined, as Windows writes them.
type file struct {
	b     []byte
	names map[string]int
	def   int
	plain bool // record without a template
}

func u16(v int) []byte { return binary.LittleEndian.AppendUint16(nil, uint16(v)) }
func u32(v int) []byte { return binary.LittleEndian.AppendUint32(nil, uint32(v)) }
func u64(v uint64) []byte {
	return binary.LittleEndian.AppendUint64(nil, v)
}

func wideBytes(s string) (b []byte) {
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, u16(int(u))...)
	}
	return b
}

func (f *file) put(parts ...[]byte) { f.b = append(f.b, bytes.Join(parts, nil)...) }

func (f *file) name(s string) {
	if at, ok := f.names[s]; ok {
		f.put(u32(at))
		return
	}
	at := len(f.b) + 4
	f.names[s] = at
	f.put(u32(at), u32(0), u16(0), u16(len(s)), wideBytes(s), u16(0))
}

func (f *file) open(s string, attrs bool) {
	kind := byte(0x01)
	if attrs {
		kind = 0x41
	}
	f.put([]byte{kind})
	if !f.plain {
		f.put(u16(0xffff))
	}
	f.put(u32(0))
	f.name(s)
	if attrs {
		f.put(u32(0))
	}
}

func (f *file) attr(name string)         { f.put([]byte{0x06}); f.name(name) }
func (f *file) text(s string)            { f.put([]byte{0x05, 1}, u16(len(s)), wideBytes(s)) }
func (f *file) sub(i int, kind byte)     { f.put([]byte{0x0e}, u16(i), []byte{kind}) }
func (f *file) leaf(s string, fn func()) { f.open(s, false); f.put([]byte{2}); fn(); f.put([]byte{4}) }

type val struct {
	kind byte
	b    []byte
}

func (f *file) record(id int, vals ...val) {
	start := len(f.b)
	f.put(u32(0x2a2a), u32(0), u64(uint64(id)), u64(133480224000000000), []byte{0x0f, 1, 1, 0}, []byte{0x0c, 1}, u32(7))
	if f.def == 0 {
		f.def = len(f.b) + 4
		f.put(u32(f.def), u32(0), make([]byte, 16), u32(0))
		from := len(f.b)
		f.put([]byte{0x0f, 1, 1, 0})
		f.leaf("Event", func() {
			f.leaf("System", func() {
				f.open("Provider", true)
				f.attr("Name")
				f.text("Microsoft-Windows-Sysmon")
				f.put([]byte{3})
				f.leaf("EventID", func() { f.sub(0, 6) })
				f.leaf("Channel", func() { f.text("Microsoft-Windows-Sysmon/Operational") })
			})
			f.leaf("EventData", func() {
				for i, n := range []string{"CommandLine", "GrantedAccess", "Sid", "Args", "Flag"} {
					f.open("Data", true)
					f.attr("Name")
					f.text(n)
					f.put([]byte{2})
					f.sub(i+1, 1)
					f.put([]byte{4})
				}
			})
		})
		f.put([]byte{0})
		copy(f.b[from-4:], u32(len(f.b)-from))
	} else {
		f.put(u32(f.def))
	}
	f.put(u32(len(vals)))
	for _, v := range vals {
		f.put(u16(len(v.b)), []byte{v.kind, 0})
	}
	for _, v := range vals {
		f.put(v.b)
	}
	size := len(f.b) - start + 4
	f.put(u32(size))
	copy(f.b[start+4:], u32(size))
}

func build(records ...func(*file)) []byte {
	f := &file{b: make([]byte, firstEntry), names: map[string]int{}}
	copy(f.b, "ElfChnk\x00")
	for _, r := range records {
		r(f)
	}
	copy(f.b[0x30:], u32(len(f.b)))
	head := make([]byte, headerSize)
	copy(head, "ElfFile\x00")
	return append(head, append(f.b, make([]byte, chunkSize-len(f.b))...)...)
}

var admins = []byte{1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0}

func sample() []byte {
	return build(func(f *file) {
		f.record(1, val{6, u16(1)}, val{1, wideBytes("cmd /c \"ş\" & 日本")}, val{20, u32(0x1010)}, val{19, admins}, val{0x81, wideBytes("a\x00b\x00")}, val{13, u32(1)})
	}, func(f *file) {
		f.record(2, val{6, u16(10)}, val{0, nil}, val{21, u64(0xffffffffffffffff)}, val{19, []byte{1, 9}}, val{0x86, append(u16(7), u16(8)...)}, val{13, u32(0)})
	})
}

func all(b []byte) (recs []Record, errs []error) {
	for r, err := range Read(bytes.NewReader(b)) {
		if err != nil {
			errs = append(errs, err)
			continue
		}
		recs = append(recs, r)
	}
	return
}

func TestRead(t *testing.T) {
	recs, errs := all(sample())
	if len(recs) != 2 || errs != nil {
		t.Fatalf("%d records, %v", len(recs), errs)
	}
	sys := map[string]any{"Provider_Name": "Microsoft-Windows-Sysmon", "EventID": int64(1), "Channel": "Microsoft-Windows-Sysmon/Operational"}
	if !reflect.DeepEqual(recs[0].System, sys) {
		t.Errorf("system: %v", recs[0].System)
	}
	for i, want := range []map[string]any{
		{"CommandLine": "cmd /c \"ş\" & 日本", "GrantedAccess": "0x1010", "Sid": "S-1-5-32-544", "Args": []any{"a", "b"}, "Flag": "true"},
		{"GrantedAccess": "0xffffffffffffffff", "Sid": "0109", "Args": []any{int64(7), int64(8)}, "Flag": "false"},
	} {
		if !reflect.DeepEqual(recs[i].Data, want) {
			t.Errorf("record %d: %#v", i+1, recs[i].Data)
		}
	}
	if y := recs[0].Time.Year(); y != 2023 {
		t.Errorf("time %v", recs[0].Time)
	}
}

// Logs that were filtered or saved again hold records that spell everything out.
func TestRecordWithoutTemplate(t *testing.T) {
	recs, errs := all(build(func(f *file) {
		f.plain = true
		start := len(f.b)
		f.put(u32(0x2a2a), u32(0), u64(1), u64(133480224000000000), []byte{0x0f, 1, 1, 0})
		f.leaf("Event", func() {
			f.leaf("System", func() {
				f.leaf("EventID", func() { f.text("33205") })
				f.leaf("Channel", func() { f.text("Application") })
			})
			f.leaf("EventData", func() {
				f.open("Data", true)
				f.attr("Name")
				f.text("action_id")
				f.put([]byte{2})
				f.text("LGIF")
				f.put([]byte{4})
			})
		})
		f.put([]byte{0})
		size := len(f.b) - start + 4
		f.put(u32(size))
		copy(f.b[start+4:], u32(size))
	}))
	if len(recs) != 1 || errs != nil {
		t.Fatalf("%d records, %v", len(recs), errs)
	}
	if got, want := fmt.Sprint(recs[0].System, recs[0].Data), "map[Channel:Application EventID:33205] map[action_id:LGIF]"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestDamage(t *testing.T) {
	if _, errs := all([]byte("PK\x03\x04 not a log")); len(errs) != 1 || !errors.Is(errs[0], ErrFormat) {
		t.Errorf("%v", errs)
	}
	b := sample()
	b[headerSize+firstEntry+24] = 0x3f // the first record starts with an unknown token
	if recs, errs := all(b); len(recs) != 1 || recs[0].ID != 2 || len(errs) != 1 {
		t.Errorf("%d records, %v", len(recs), errs)
	}
	if recs, _ := all(sample()[:headerSize+firstEntry+300]); len(recs) != 0 {
		t.Errorf("a cut off file gave %d records", len(recs))
	}
}

// A template that contains itself would never end.
func TestTemplateLoop(t *testing.T) {
	b := make([]byte, chunkSize)
	copy(b, "ElfChnk\x00")
	copy(b[0x30:], u32(2000))
	at := firstEntry
	copy(b[at:], bytes.Join([][]byte{u32(0x2a2a), u32(1000), u64(1), u64(0)}, nil))
	ref := bytes.Join([][]byte{{0x0c, 1}, u32(1), u32(900), u32(0)}, nil)
	copy(b[at+24:], ref)
	copy(b[900+20:], u32(3*len(ref)))
	for i := range 3 {
		copy(b[924+i*len(ref):], ref)
	}
	head := append([]byte("ElfFile\x00"), make([]byte, headerSize-8)...)
	if _, errs := all(append(head, b...)); len(errs) != 1 || !errors.Is(errs[0], errTooDeep) {
		t.Errorf("%v", errs)
	}
}

// FuzzRead must never crash or hang. YAMORI_EVTX may name a directory with real files to start from.
func FuzzRead(f *testing.F) {
	f.Add(sample())
	real, _ := filepath.Glob(filepath.Join(os.Getenv("YAMORI_EVTX"), "*.evtx"))
	for _, p := range real[:min(len(real), 40)] {
		if b, err := os.ReadFile(p); err == nil && len(b) < 200_000 {
			f.Add(b)
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) { all(b) })
}
