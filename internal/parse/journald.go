package parse

import (
	"encoding/json"
	"path"
	"strconv"
	"strings"
	"time"

	"yamori/internal/event"
)

// Journald parses one entry of "journalctl -o json". Fields that start with an underscore
// are added by journald itself, so unlike plain syslog they show who really wrote an entry.
func Journald(line string, _ time.Time) (*event.Event, error) {
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		return nil, ErrFormat
	}
	str := func(k string) string { s, _ := m[k].(string); return s }
	us, err := strconv.ParseInt(str("__REALTIME_TIMESTAMP"), 10, 64)
	if err != nil || us <= 0 {
		return nil, ErrFormat
	}
	ev := &event.Event{Time: time.UnixMicro(us), Host: str("_HOSTNAME"), Message: journalText(m["MESSAGE"]),
		Source: event.LogSource{Product: "linux"}, Fields: map[string]any{}}
	for from, to := range map[string]string{"_EXE": "exe", "_SYSTEMD_UNIT": "unit", "_CMDLINE": "writer_command"} {
		if s := str(from); s != "" {
			ev.Fields[to] = s
		}
	}
	for from, to := range map[string]string{"_PID": "pid", "_UID": "uid", "PRIORITY": "severity"} {
		if n, err := strconv.ParseInt(str(from), 10, 64); err == nil {
			ev.Fields[to] = n
		}
	}
	app := str("SYSLOG_IDENTIFIER")
	if app == "" {
		app = str("_COMM")
	}
	exe := strings.TrimSuffix(str("_EXE"), " (deleted)") // still running after an upgrade
	if app == "kernel" && str("_TRANSPORT") != "kernel" || impostor(app, exe) {
		ev.Fields["claimed_process"] = app
		app = exe // the full path, since the name alone may be copied too
	}
	enrich(ev, app)
	return ev, nil
}

// impostor reports whether an entry that claims to come from sshd or sudo was written by
// another program. Any local user can do that with "logger -t sshd". An entry without a
// known program is believed: journald cannot always look up a process that ended quickly.
func impostor(app, exe string) bool {
	if exe == "" {
		return false
	}
	base := path.Base(exe)
	switch app {
	case "sudo":
		if base != "sudo" && base != "sudo-rs" {
			return true
		}
	case "sshd", "sshd-session", "sshd-auth":
		if base != "sshd" && base != "sshd-session" && base != "sshd-auth" {
			return true
		}
	default:
		return false
	}
	for _, dir := range []string{"/usr/", "/bin/", "/sbin/", "/nix/store/"} {
		if strings.HasPrefix(path.Clean(exe), dir) {
			return false
		}
	}
	return true
}

// journalText reads MESSAGE, which is a list of byte values when it is not valid UTF-8.
func journalText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		b := make([]byte, 0, len(t))
		for _, x := range t {
			n, ok := x.(float64)
			if !ok || n < 0 || n > 255 {
				return ""
			}
			b = append(b, byte(n))
		}
		return strings.ToValidUTF8(string(b), "\uFFFD")
	}
	return ""
}
