package parse

import (
	"net/netip"
	"regexp"
	"strconv"

	"yamori/internal/event"
)

// The names of users are attacker controlled. They are matched greedily, so that the address is
// the one that the server wrote after them.
var (
	dovecotLogin = regexp.MustCompile(`^(?:imap|pop3|submission|managesieve|sieve)-login: (.*?)user=<(.*)>, (?:method=[^,]*, )?rip=([\da-fA-F.:]+)`)
	dovecotFail  = regexp.MustCompile(`auth failed, (\d{1,6}) attempts`)
	postfixFail  = regexp.MustCompile(`^warning: [^\[\]]*\[([\da-fA-F.:]+)\]: SASL (\S+) authentication failed(?:.*, sasl_username=(.*))?`)
	postfixOK    = regexp.MustCompile(`^[0-9A-Za-z]+: client=[^\[\]]*\[([\da-fA-F.:]+)\], sasl_method=([^,]+), sasl_username=(.*)$`)
	vsftpdLogin  = regexp.MustCompile(`^\[(.*)\] (OK|FAIL) LOGIN: Client "([\da-fA-F.:]+)"`)
	vsftpdFile   = regexp.MustCompile(`^[A-Z][a-z]{2} ([A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2} \d{4}) \[pid (\d+)\] (\[.*\] (?:OK|FAIL) .*)$`)
)

// serviceLogin records a login to a mail or FTP server.
func serviceLogin(ev *event.Event, kind string, ok bool, user, ip string) {
	f := ev.Fields
	f["action"], f["outcome"], f["login_type"] = "login", "failure", kind
	if ok {
		f["outcome"] = "success"
	}
	if user != "" {
		f["user"] = user
	}
	if a, err := netip.ParseAddr(ip); err == nil {
		f["src_ip"] = a.Unmap().String()
	}
}

func enrichMail(ev *event.Event) {
	if m := dovecotLogin.FindStringSubmatch(ev.Message); m != nil {
		if n := dovecotFail.FindStringSubmatch(m[1]); n != nil {
			serviceLogin(ev, "mail", false, m[2], m[3])
			if tries, _ := strconv.ParseInt(n[1], 10, 64); tries > 1 {
				ev.Fields["repeated"] = tries
			}
		} else if m[1] == "Login: " {
			serviceLogin(ev, "mail", true, m[2], m[3])
		}
	} else if m := postfixFail.FindStringSubmatch(ev.Message); m != nil {
		serviceLogin(ev, "mail", false, m[3], m[1])
	} else if m := postfixOK.FindStringSubmatch(ev.Message); m != nil {
		serviceLogin(ev, "mail", true, m[3], m[1])
	}
}

func enrichFTP(ev *event.Event) {
	if m := vsftpdLogin.FindStringSubmatch(ev.Message); m != nil {
		serviceLogin(ev, "ftp", m[2] == "OK", m[1], m[3])
	}
}
