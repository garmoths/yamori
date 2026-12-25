// Package parse turns raw log lines into normalized events.
package parse

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"yamori/internal/event"
)

// MaxLine is the largest single record accepted, in bytes.
const MaxLine = 256 << 10

// MaxSkew is how far ahead of the server clock an event may claim to be.
const MaxSkew = 10 * time.Minute

var (
	ErrEmpty   = errors.New("empty line")
	ErrTooLong = errors.New("line exceeds maximum length")
	ErrFormat  = errors.New("line does not match format")
)

// Func parses one line. now anchors formats that omit the year.
type Func func(line string, now time.Time) (*event.Event, error)

var formats = map[string]Func{"json": JSON, "syslog": Syslog, "nginx": Nginx, "journald": Journald, "auditd": Auditd, "cloudtrail": CloudTrail, "network": Device, "windows": Windows}

// Names lists the formats for help texts.
const Names = "syslog, journald, auditd, nginx, windows, network, cloudtrail or json"

// Lookup returns the parser for a format name.
func Lookup(format string) (Func, bool) { f, ok := formats[format]; return f, ok }

// Raw keeps a line that could not be parsed: dropping it would give attackers a way to hide.
func Raw(line, format string, err error, now time.Time) *event.Event {
	msg := strings.ToValidUTF8(strings.TrimRight(line[:min(len(line), 8<<10)], "\r\n"), "\uFFFD")
	return &event.Event{ID: event.NewID(), Time: now.UTC(), Received: now.UTC(), Message: msg,
		Source: event.LogSource{Product: "yamori", Service: "unparsed"},
		Fields: map[string]any{"format": format, "parse_error": err.Error(), "length": int64(len(line))}}
}

// Line validates size, parses, and fills in the common envelope.
func Line(format, line string, now time.Time) (*event.Event, error) {
	f, ok := Lookup(format)
	if !ok {
		return nil, fmt.Errorf("unknown format %q", format)
	}
	line = strings.TrimRight(line, "\r\n")
	if strings.TrimSpace(line) == "" {
		return nil, ErrEmpty
	}
	if len(line) > MaxLine {
		return nil, ErrTooLong
	}
	ev, err := f(strings.ToValidUTF8(line, "\uFFFD"), now)
	if err != nil {
		return nil, err
	}
	Finish(ev, now)
	return ev, nil
}

// Finish fills in the envelope of a parsed event and corrects impossible times.
func Finish(ev *event.Event, now time.Time) {
	ev.ID, ev.Received = event.NewID(), now.UTC()
	if ev.Time.IsZero() {
		ev.Time = now
	}
	// Correlation windows run on event time, so a forged future timestamp must not be trusted.
	if ev.Time.After(now.Add(MaxSkew)) {
		ev.Fields["original_time"] = ev.Time.UTC().Format(time.RFC3339)
		ev.Time = now
	}
	ev.Time = ev.Time.UTC()
}

// JSON parses an object. The reserved key "logsource" selects routing; time and host
// are taken from the first common field name present.
func JSON(line string, _ time.Time) (*event.Event, error) {
	dec := json.NewDecoder(bytes.NewReader([]byte(line)))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if m == nil {
		return nil, ErrFormat
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data", ErrFormat)
	}
	ev := &event.Event{}
	if ls, ok := m["logsource"].(map[string]any); ok {
		ev.Source.Product, _ = ls["product"].(string)
		ev.Source.Service, _ = ls["service"].(string)
		ev.Source.Category, _ = ls["category"].(string)
		delete(m, "logsource")
	}
	fields, err := event.Flatten(m)
	if err != nil {
		return nil, err
	}
	ev.Fields = fields
	for _, k := range []string{"@timestamp", "timestamp", "time", "UtcTime", "eventTime"} {
		if s, ok := fields[k].(string); ok {
			if t, ok := parseTime(s); ok {
				ev.Time = t
				break
			}
		}
	}
	ev.Host = first(fields, "host", "hostname", "host.name", "Computer")
	if ev.Message = first(fields, "message", "msg"); ev.Message == "" {
		ev.Message = line
	}
	return ev, nil
}

func parseTime(s string) (time.Time, bool) {
	for _, l := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999", "2006-01-02T15:04:05.999999999"} {
		if t, err := time.Parse(l, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func first(f map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := f[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}
