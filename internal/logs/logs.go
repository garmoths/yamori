// Package logs finds out which log files a machine has and how they are written.
package logs

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"yamori/internal/parse"
)

// Source is one log. An empty Path stands for the systemd journal.
type Source struct {
	Format, Path string // Path may be a pattern, so that sites added later are found too
}

func (s Source) String() string {
	if s.Path == "" {
		return "journal"
	}
	return s.Format + "=" + s.Path
}

// Parse reads "journal", "/path" or "format=/path".
func Parse(arg string) Source {
	if arg == "journal" {
		return Source{Format: "journald"}
	}
	if f, p, ok := strings.Cut(arg, "="); ok {
		if _, known := parse.Lookup(f); known {
			return Source{f, p}
		}
	}
	return Source{Path: arg}
}

// Guess names the format of the sampled lines, or returns "" if none fits most of them.
func Guess(lines []string) string {
	votes, total := map[string]int{}, 0
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		total++
		if f := guess(l); f != "" {
			votes[f]++
		}
	}
	for f, n := range votes {
		if n*2 > total {
			return f
		}
	}
	return ""
}

func guess(line string) string {
	if strings.HasPrefix(strings.TrimSpace(line), "{") {
		var m map[string]json.RawMessage
		if json.Unmarshal([]byte(line), &m) != nil {
			return ""
		}
		has := func(keys ...string) bool {
			return !slices.ContainsFunc(keys, func(k string) bool { _, ok := m[k]; return !ok })
		}
		switch {
		case has("__REALTIME_TIMESTAMP"):
			return "journald"
		case has("eventSource", "eventName"):
			return "cloudtrail"
		case has("EventID"), has("winlog"), has("Event"):
			return "windows"
		}
		return "json"
	}
	for _, f := range []string{"nginx", "auditd", "syslog", "network"} {
		if p, _ := parse.Lookup(f); p != nil {
			if ev, err := p(line, time.Now()); err == nil && ev != nil {
				return f
			}
		}
	}
	return ""
}

// GuessFile reads the first lines of a file, also of a compressed one.
func GuessFile(path string) string {
	f, err := Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	s := bufio.NewScanner(io.LimitReader(f, 1<<20))
	s.Buffer(nil, parse.MaxLine)
	var lines []string
	for len(lines) < 20 && s.Scan() {
		lines = append(lines, s.Text())
	}
	return Guess(lines)
}

type unzipped struct {
	io.Reader
	io.Closer
}

// Open opens a file and unpacks it if its name ends in .gz, as rotated logs do.
func Open(path string) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if err != nil || !strings.HasSuffix(path, ".gz") {
		return f, err
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return unzipped{gz, f}, nil
}

// Files returns what a path or pattern stands for now, without rotated copies.
func Files(pattern string) []string {
	if !strings.ContainsAny(pattern, "*?[") {
		return []string{pattern}
	}
	found, _ := filepath.Glob(pattern)
	return slices.DeleteFunc(found, func(p string) bool {
		info, err := os.Stat(p)
		if err != nil || !info.Mode().IsRegular() {
			return true
		}
		ext := strings.TrimPrefix(filepath.Ext(p), ".")
		return slices.Contains([]string{"gz", "bz2", "xz", "zst", "old"}, ext) || ext != "" && strings.Trim(ext, "0123456789") == "" ||
			strings.HasSuffix(p, "-bytes_log") || errorLog.MatchString(filepath.Base(p))
	})
}

// errorLog matches "error" as a word: a site may be called terrorwatch.example.
var errorLog = regexp.MustCompile(`(?:^|[._-])errors?(?:[._-]|$)`)

// places lists where common systems and hosting panels keep their logs.
var places = []Source{
	{"auditd", "/var/log/audit/audit.log"},
	{"nginx", "/var/log/nginx/*access*log"},
	{"nginx", "/var/log/apache2/*access*log"},
	{"nginx", "/var/log/httpd/*access*log"},
	{"nginx", "/var/log/caddy/*access*log"},
	{"nginx", "/var/log/traefik/*access*log"},
	{"json", "/var/log/suricata/eve.json"},
	{"syslog", "/var/log/vsftpd.log"},
	{"nginx", "/var/www/vhosts/system/*/logs/*access*log"}, // Plesk
	{"nginx", "/var/log/apache2/domlogs/*"},                // cPanel
}

// configs are the files in which web servers name their access logs.
var configs = []string{"/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*", "/etc/nginx/vhosts.d/*.conf",
	"/etc/apache2/sites-enabled/*", "/etc/apache2/conf-enabled/*", "/etc/httpd/conf/httpd.conf", "/etc/httpd/conf.d/*.conf"}

var accessLog = regexp.MustCompile(`(?mi)^\s*(?:access_log|CustomLog)\s+"?(/[^\s;"$%|{}]+)`)

// configured returns access logs outside the usual places, as the web servers name them.
func configured(root string) (out []Source) {
	for _, c := range configs {
		files, _ := filepath.Glob(filepath.Join(root, c))
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil || len(b) > 1<<20 {
				continue
			}
			for _, m := range accessLog.FindAllSubmatch(b, -1) {
				s := Source{"nginx", path.Clean(string(m[1]))}
				usual := slices.ContainsFunc(places, func(p Source) bool { ok, _ := path.Match(p.Path, s.Path); return ok })
				if !usual && !slices.Contains(out, s) && holds(root, s) {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

// holds reports whether a log exists and has the expected format. An empty file has no format
// yet, but its place says what it will hold.
func holds(root string, s Source) bool {
	return slices.ContainsFunc(Files(filepath.Join(root, s.Path)), func(p string) bool {
		info, err := os.Stat(p)
		return err == nil && info.Mode().IsRegular() && (info.Size() == 0 || fits(GuessFile(p), s.Format))
	})
}

// fits accepts web servers that write JSON: the parser for access logs reads both.
func fits(found, wanted string) bool { return found == wanted || found == "json" && wanted == "nginx" }

// Find lists the logs of this machine. root is "/" except in tests. The journal already holds
// what the files under /var/log repeat, so those are used only without it.
func Find(root string) []Source {
	var out []Source
	if _, err := os.Stat(filepath.Join(root, "run/systemd/journal")); err == nil {
		out = append(out, Source{Format: "journald"})
	} else {
		for _, p := range []string{"/var/log/auth.log", "/var/log/secure", "/var/log/messages", "/var/log/syslog"} {
			if _, err := os.Stat(filepath.Join(root, p)); err == nil {
				out = append(out, Source{"syslog", p})
			}
		}
	}
	for _, s := range places {
		if holds(root, s) {
			out = append(out, s)
		}
	}
	return append(out, configured(root)...)
}
