package parse

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"yamori/internal/event"
)

var (
	rfc3164 = regexp.MustCompile(`^(?:<(\d{1,3})>)?([A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}(?:\.\d{1,9})?) (\S+) ([^\s:\[]+)(?:\[(\d+)\])?: ?(.*)$`)
	// Debian 12, Ubuntu 24.04 and later write files with full timestamps.
	isoFile = regexp.MustCompile(`^(?:<(\d{1,3})>)?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\S+) (\S+) ([^\s:\[]+)(?:\[(\d+)\])?: ?(.*)$`)
	rfc5424 = regexp.MustCompile(`^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:\[(?:[^\]\\]|\\.)*\])+) ?(.*)$`)

	// The user name is attacker controlled and may itself contain " from 1.2.3.4 port 22".
	// The greedy (.*) plus the end anchor binds src_ip to the LAST occurrence, which sshd
	// wrote, so a crafted user name cannot spoof the source address.
	sshAuth    = regexp.MustCompile(`^(Failed|Accepted) (\S+) for (invalid user )?(.*) from (\S+) port (\d+)(?: ssh2)?(?:: (.*))?$`)
	sshInvalid = regexp.MustCompile(`^Invalid user (.*) from (\S+)(?: port (\d+))?$`)
	// What sshd writes when a client leaves without having tried a password, for example because
	// only keys are accepted. The address is the last one here too.
	sshAborted = regexp.MustCompile(`^(?:Connection (?:closed|reset) by|Disconnected from) (authenticating|invalid) user (.*) (\S+) port (\d+)(?: \[preauth\])?$`)
	sshError   = regexp.MustCompile(`^error: (maximum authentication attempts exceeded|PAM: .*?) for (invalid user |illegal user )?(.*) from (\S+?)(?: port (\d+))?(?: ssh2)?(?: \[preauth\])?$`)
	// rsyslog can shorten repeated messages.
	repeated = regexp.MustCompile(`^message repeated (\d{1,6}) times: \[ ?(.*)\]$`)
	pamFail  = regexp.MustCompile(`^pam_\w+\(([\w.@-]+):auth\): authentication failure;.* rhost=(\S*)(?: +user=(.*))?$`)
	cronCmd  = regexp.MustCompile(`^\((.+?)\) CMD \((.*)\)$`)
	sudoCmd  = regexp.MustCompile(`^\s*(\S+) : (?:(.+?) ; )?TTY=(\S+) ; PWD=(.*?) ; USER=(\S+) ;(?: .*?;)? COMMAND=(.*)$`)
)

// Syslog parses RFC 3164 and RFC 5424 lines and the files of newer rsyslog versions, and enriches sshd and sudo messages.
func Syslog(line string, now time.Time) (*event.Event, error) {
	ev := &event.Event{Fields: map[string]any{}, Source: event.LogSource{Product: "linux"}}
	var pri, app, pid string
	if m := rfc5424.FindStringSubmatch(line); m != nil {
		pri, app, pid = m[1], dash(m[4]), dash(m[5])
		structured(ev.Fields, m[7])
		if id := dash(m[6]); id != "" {
			ev.Fields["msgid"] = id
		}
		if t, err := time.Parse(time.RFC3339Nano, m[2]); err == nil {
			ev.Time = t
		}
		ev.Host, ev.Message = dash(m[3]), strings.TrimPrefix(m[8], "\uFEFF")
	} else if m := rfc3164.FindStringSubmatch(line); m != nil {
		pri, app, pid = m[1], m[4], m[5]
		t, err := time.ParseInLocation("Jan _2 15:04:05", m[2], now.Location())
		if err != nil {
			return nil, ErrFormat
		}
		ev.Time = inferYear(t, now)
		ev.Host, ev.Message = m[3], m[6]
	} else if m := isoFile.FindStringSubmatch(line); m != nil {
		t, ok := parseTime(m[2], now.Location())
		if !ok {
			return nil, ErrFormat
		}
		pri, app, pid = m[1], m[4], m[5]
		ev.Time, ev.Host, ev.Message = t, m[3], m[6]
	} else if m := vsftpdFile.FindStringSubmatch(line); m != nil {
		t, err := time.ParseInLocation("Jan _2 15:04:05 2006", m[1], now.Location())
		if err != nil {
			return nil, ErrFormat
		}
		app, pid = "vsftpd", m[2]
		ev.Time, ev.Message = t, m[3]
	} else {
		return nil, ErrFormat
	}
	if pri != "" {
		p, _ := strconv.Atoi(pri)
		if p > 191 {
			return nil, ErrFormat
		}
		ev.Fields["facility"], ev.Fields["severity"] = int64(p/8), int64(p%8)
	}
	if n, err := strconv.ParseInt(pid, 10, 64); err == nil {
		ev.Fields["pid"] = n
	}
	if app == "CEF" && readCEF(ev, "CEF:"+ev.Message) || strings.HasPrefix(line, "<") && strings.HasPrefix(ev.Message, "CEF:") && readCEF(ev, ev.Message) {
		return ev, nil
	}
	enrich(ev, app)
	return ev, nil
}

var sdParam = regexp.MustCompile(` ([^\s="\]]{1,64})="((?:[^"\\\]]|\\.)*)"`)

// structured copies the parameters that RFC 5424 allows in front of the message.
func structured(f map[string]any, data string) {
	for _, m := range sdParam.FindAllStringSubmatch(data, event.MaxFields/2) {
		if _, seen := f[m[1]]; !seen {
			f[m[1]] = strings.NewReplacer(`\"`, `"`, `\]`, `]`, `\\`, `\`).Replace(m[2])
		}
	}
	adopt(f)
}

// enrich sets the service and extracts fields from messages of known programs.
func enrich(ev *event.Event, app string) {
	if app != "" {
		ev.Fields["process"] = app
	}
	if m := repeated.FindStringSubmatch(ev.Message); m != nil {
		ev.Fields["repeated"], _ = strconv.ParseInt(m[1], 10, 64)
		ev.Message = m[2]
	}
	switch app {
	case "sshd", "sshd-session", "sshd-auth":
		ev.Source.Service = "sshd"
		enrichSSH(ev)
	case "sudo", "sudo-rs":
		ev.Source.Service = "sudo"
		enrichSudo(ev)
	case "kernel":
		ev.Source.Service = "kernel"
		enrichKernel(ev)
	case "CRON", "cron", "crond":
		ev.Source.Service = "cron"
		if m := cronCmd.FindStringSubmatch(ev.Message); m != nil {
			// The account the job runs as did not do anything itself, so it is not the "user".
			ev.Fields["action"], ev.Fields["target_user"], ev.Fields["CommandLine"] = "cron", m[1], m[2]
		}
	case "dovecot":
		ev.Source.Service = "dovecot"
		enrichMail(ev)
	case "vsftpd":
		ev.Source.Service = "vsftpd"
		enrichFTP(ev)
		enrichPAM(ev)
	default:
		ev.Source.Service = app
		if strings.HasPrefix(app, "postfix/") {
			ev.Source.Service = "postfix"
			enrichMail(ev)
			return
		}
		enrichPAM(ev)
	}
}

// enrichPAM reads the failures of su, login, vsftpd and other programs. sshd and sudo describe
// theirs better in messages of their own.
func enrichPAM(ev *event.Event) {
	m := pamFail.FindStringSubmatch(ev.Message)
	if m == nil {
		return
	}
	f := ev.Fields
	f["action"], f["outcome"], f["pam_service"] = "login", "failure", m[1]
	if m[3] != "" {
		f["user"] = m[3]
	}
	if ip, err := netip.ParseAddr(m[2]); err == nil {
		f["src_ip"] = ip.String()
	}
}

// inferYear picks the year that puts t closest to now without being over a day ahead,
// so December lines read in January are dated to the previous year.
func inferYear(t, now time.Time) time.Time {
	t = time.Date(now.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), now.Location())
	if t.After(now.Add(24 * time.Hour)) {
		t = t.AddDate(-1, 0, 0)
	}
	return t
}

func dash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

func enrichSSH(ev *event.Event) {
	f := ev.Fields
	if m := sshAuth.FindStringSubmatch(ev.Message); m != nil {
		f["action"], f["outcome"] = "login", "failure"
		if m[1] == "Accepted" {
			f["outcome"] = "success"
		}
		f["auth_method"], f["user"], f["src_ip"] = m[2], m[4], m[5]
		f["user_exists"] = m[3] == ""
		f["src_port"], _ = strconv.ParseInt(m[6], 10, 64)
		if k := strings.Fields(m[7]); m[2] == "publickey" && len(k) > 1 { // tells who it was behind a shared account
			f["key_type"], f["key_fingerprint"] = k[0], k[1]
		}
	} else if m := sshInvalid.FindStringSubmatch(ev.Message); m != nil {
		f["action"], f["user"], f["src_ip"], f["user_exists"] = "invalid_user", m[1], m[2], false
	} else if m := sshAborted.FindStringSubmatch(ev.Message); m != nil {
		// Not a failed login: sshd writes this line in addition to those about passwords.
		f["action"], f["user_exists"], f["user"], f["src_ip"] = "login_aborted", m[1] != "invalid", m[2], m[3]
		f["src_port"], _ = strconv.ParseInt(m[4], 10, 64)
	} else if m := sshError.FindStringSubmatch(ev.Message); m != nil {
		f["action"], f["reason"], f["user_exists"], f["user"], f["src_ip"] = "login_error", m[1], m[2] == "", m[3], m[4]
	}
}

func enrichSudo(ev *event.Event) {
	m := sudoCmd.FindStringSubmatch(ev.Message)
	if m == nil {
		return
	}
	f := ev.Fields
	f["action"], f["user"], f["tty"], f["cwd"] = "sudo", m[1], m[3], m[4]
	f["target_user"], f["CommandLine"] = m[5], m[6]
	f["outcome"] = "success"
	if m[2] != "" {
		f["outcome"], f["reason"] = "failure", m[2]
	}
}
