package rules_test

import (
	"fmt"
	"testing"
	"time"

	"yamori/internal/detect"
	"yamori/internal/parse"
	"yamori/internal/sigma"
	"yamori/rules"
)

// Ordinary commands and requests that resemble an attack. The attacks themselves are part of the
// simulated intrusion.
func TestLinuxAndWebRulesSpareNormalWork(t *testing.T) {
	t.Parallel()
	e, err := sigma.LoadFS(rules.Files)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var lines [][2]string
	for i, c := range []string{`a0="curl" a1="-o" a2="/srv/x.sh" a3="https://example.com/x.sh"`, `a0="sh" a1="-c" a2="curl -s https://example.com/a.json | jq .share"`,
		`a0="cat" a1="/root/.ssh/authorized_keys"`, `a0="chmod" a1="755" a2="/srv/run.sh"`, `a0="chmod" a1="-R" a2="g+rwX" a3="/srv/4755"`, `a0="chmod" a1="1777" a2="/srv/tmp"`,
		`a0="docker" a1="run" a2="-v" a3="/srv:/srv" a4="nginx"`, `a0="docker" a1="ps"`, `a0="grep" a1="-n" a2="history" a3="notes.txt"`, `a0="nc" a1="-z" a2="db-1" a3="5432"`} {
		lines = append(lines, [2]string{"auditd", fmt.Sprintf("type=EXECVE msg=audit(%d.000:%d): argc=4 %s", now.Unix(), i, c)})
	}
	for _, m := range []string{"CRON[1]: (root) CMD (/usr/lib/sysstat/sa1 1 1)", "CRON[1]: (www-data) CMD (curl -fsS https://example.com/cron.php > /dev/null)", "crond[1]: (root) CMD (sh /opt/clean.sh /tmp/cache)",
		"usermod[1]: add 'eve' to group 'printers'", "useradd[1]: new user: name=eve, UID=1005, GID=1005, home=/home/eve, shell=/bin/bash, from=none", "groupadd[1]: group added to /etc/group: name=docker, GID=998",
		"su[1]: pam_unix(su:auth): authentication failure; logname= uid=1000 euid=0 tty=/dev/pts/0 ruser=bob rhost=  user=root", "app[1]: add 'eve' to group 'sudo'"} {
		lines = append(lines, [2]string{"syslog", now.Format("Jan _2 15:04:05") + " web1 " + m})
	}
	for _, r := range []string{`/p?id=1&id=2 200`, `/p;id=4?x=a|b 200`, `/search?q=how+to+use+cat|dog 200`, `/.env 404`, `/env 200`, `/.git/config 403`, `/a?next=javascript:void 200`,
		`/a?html=%3Cb%3Eon%20time%3C/b%3E 200`, `/docs/php-filter 200`, `/.well-known/security.txt 200`, `/a?t=1;2;3 200`, `/a?q=description%20on%20script 200`} {
		var uri string
		var status int
		fmt.Sscanf(r, "%s %d", &uri, &status)
		lines = append(lines, [2]string{"nginx", fmt.Sprintf(`192.0.2.1 - - [%s] "GET %s HTTP/1.1" %d 1 "-" "Mozilla/5.0"`, now.Format("02/Jan/2006:15:04:05 -0700"), uri, status)})
	}
	for _, l := range lines {
		ev, err := parse.Line(l[0], l[1], now)
		if err != nil {
			t.Fatalf("%s: %v", l[1], err)
		}
		for _, a := range detect.New(e).Process(ev) {
			t.Errorf("%s on %s", a.Title, l[1])
		}
	}
}
