package parse

import (
	"cmp"
	"encoding/hex"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"yamori/internal/event"
)

var (
	auditHead = regexp.MustCompile(`^(?:node=(\S+) )?type=(\S+) msg=audit\((\d{1,12})\.(\d{3}):(\d+)\): ?(.*)$`)
	auditArg  = regexp.MustCompile(`^a(\d{1,6})(?:\[(\d{1,6})\])?$`) // a2, or a2[0] for a part of a long one
)

// Auditd parses one record of the Linux audit log. The field names are the ones the kernel
// uses, which is also what public Sigma rules for auditd expect.
func Auditd(line string, _ time.Time) (*event.Event, error) {
	m := auditHead.FindStringSubmatch(line)
	if m == nil {
		return nil, ErrFormat
	}
	sec, _ := strconv.ParseInt(m[3], 10, 64)
	ms, _ := strconv.ParseInt(m[4], 10, 64)
	f := map[string]any{"type": m[2], "audit_id": m[5]}
	ev := &event.Event{Time: time.Unix(sec, ms*int64(time.Millisecond)), Host: m[1], Message: line, Fields: f,
		Source: event.LogSource{Product: "linux", Service: "auditd"}}
	if err := auditFields(f, m[6], m[2] == "EXECVE"); err != nil {
		return nil, err
	}
	if m[2] == "EXECVE" {
		if cmd := commandLine(f); cmd != "" {
			f["CommandLine"], ev.Message = cmd, cmd
		}
	}
	// AUID is the account that signed in, which stays the same after sudo or su.
	if u := first(f, "acct", "AUID"); u != "" && u != "unset" {
		f["user"] = u
	}
	if a := first(f, "addr"); a != "" && a != "?" {
		f["src_ip"] = a
	}
	switch first(f, "res", "success") {
	case "success", "yes", "1":
		f["outcome"] = "success"
	case "failed", "no", "0":
		f["outcome"] = "failure"
	}
	return ev, nil
}

// commandLine joins the arguments of an EXECVE record. The kernel cuts long arguments into
// parts and long commands into several records, of which only the first one starts with a0.
// All of them are read, or padding a command would hide it from every rule.
func commandLine(f map[string]any) string {
	type part struct {
		arg, piece int
		text       string
	}
	var parts []part
	for k, v := range f {
		if m := auditArg.FindStringSubmatch(k); m != nil {
			s, _ := v.(string)
			arg, _ := strconv.Atoi(m[1])
			piece, _ := strconv.Atoi(m[2])
			parts = append(parts, part{arg, piece, s})
		}
	}
	slices.SortFunc(parts, func(a, b part) int { return cmp.Or(a.arg-b.arg, a.piece-b.piece) })
	var b strings.Builder
	for i, p := range parts {
		if i > 0 && p.arg != parts[i-1].arg {
			b.WriteByte(' ')
		}
		b.WriteString(p.text)
	}
	return b.String()
}

// auditFields reads key=value pairs. The first value of a key wins: the kernel writes its
// own fields before any text that a program supplied.
func auditFields(f map[string]any, s string, execve bool) error {
	for s != "" {
		s = strings.TrimLeft(s, " \x1d")
		key, rest, ok := strings.Cut(s, "=")
		if !ok {
			return nil
		}
		if i := strings.LastIndexAny(key, " \x1d"); i >= 0 {
			key = key[i+1:] // words that are not pairs
		}
		var v string
		quoted := false
		switch {
		case strings.HasPrefix(rest, `"`):
			v, s, _ = strings.Cut(rest[1:], `"`)
			quoted = true
		case strings.HasPrefix(rest, "'"):
			// Only user space messages use these: msg='op=login acct="x" res=failed'
			inner, after := rest[1:], ""
			if i := strings.LastIndexByte(inner, '\''); i >= 0 {
				inner, after = inner[:i], inner[i+1:]
			}
			if err := auditFields(f, strings.ReplaceAll(inner, "'", " "), false); err != nil {
				return err
			}
			s = after
			continue
		default:
			i := strings.IndexAny(rest, " \x1d")
			if i < 0 {
				i = len(rest)
			}
			v, s = rest[:i], rest[i:]
		}
		if key == "" {
			continue
		}
		if !quoted && (execve && auditArg.MatchString(key) || encoded[key]) {
			v = unhex(v)
		}
		if _, dup := f[key]; dup {
			continue
		}
		if len(f) >= event.MaxFields {
			return event.ErrTooManyFields
		}
		f[key] = v
	}
	return nil
}

// encoded lists the fields the kernel writes as hex when they contain special characters.
var encoded = map[string]bool{"comm": true, "exe": true, "name": true, "cwd": true, "proctitle": true, "acct": true, "key": true, "cmd": true}

func unhex(s string) string {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) == 0 {
		return s
	}
	return strings.ToValidUTF8(strings.ReplaceAll(strings.TrimRight(string(b), "\x00"), "\x00", " "), "\uFFFD")
}
