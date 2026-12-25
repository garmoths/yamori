package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"yamori/internal/client"
	"yamori/internal/disk"
	"yamori/internal/logs"
	"yamori/internal/ruleset"
)

// survey looks at a machine before anything is installed, so that nobody has to know which
// logs it writes. It only reads.
func (m machine) survey() []finding {
	system := fmt.Sprintf("%s, %d CPU", m.system(), runtime.NumCPU())
	if n := m.memory(); n > 0 {
		system += fmt.Sprintf(", %.1f GB RAM", float64(n)/(1<<30))
	}
	out := []finding{{name: "System", detail: system}}
	if free, total, err := disk.Space(m.root); err == nil {
		out = append(out, finding{name: "Disk", detail: fmt.Sprintf(tr("%.1f GB free of %.1f GB"), float64(free)/(1<<30), float64(total)/(1<<30)),
			help: "Make room before the logs fill the disk.", note: disk.Low(free, total)})
	}
	sources := logs.Find(m.root)
	if len(sources) == 0 {
		out = append(out, finding{name: "Logs", detail: tr("none found in the usual places"), help: "Run this with sudo.", note: true})
	}
	for _, s := range sources {
		out = append(out, finding{name: "Logs", detail: sourceNames([]logs.Source{s})})
	}
	return append(out, m.gaps(sources)...)
}

// gaps names what happens on this machine but reaches no log that is read.
func (m machine) gaps(sources []logs.Source) (out []finding) {
	has := func(format string) bool {
		return slices.ContainsFunc(sources, func(s logs.Source) bool { return s.Format == format })
	}
	open := m.listening()
	if (open[80] || open[443]) && !has("nginx") {
		out = append(out, finding{name: "Web server", detail: tr("running, but its access log was not found"), help: "In a container it writes elsewhere. Add the file in " + units + "yamori-agent.service, which says how.", note: true})
	}
	if runtime.GOOS == "linux" && !has("auditd") {
		out = append(out, finding{name: "Programs", detail: tr("started programs are not recorded"), help: "To see them, install auditd and add to /etc/audit/rules.d/yamori.rules: -a always,exit -F arch=b64 -S execve", note: true})
	}
	return out
}

func (m machine) system() string {
	b, _ := os.ReadFile(m.path("/etc/os-release"))
	for line := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return runtime.GOOS
}

func (m machine) memory() uint64 {
	b, _ := os.ReadFile(m.path("/proc/meminfo"))
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "MemTotal:" {
			kb, _ := strconv.ParseUint(f[1], 10, 64)
			return kb << 10
		}
	}
	return 0
}

// listening returns the TCP ports on which programs wait for connections.
func (m machine) listening() map[int]bool {
	out := map[int]bool{}
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, _ := os.ReadFile(m.path(p))
		s := bufio.NewScanner(bytes.NewReader(b))
		for s.Scan() {
			f := strings.Fields(s.Text()) // number, local address:port, remote, state
			if len(f) < 4 || f[3] != "0A" {
				continue
			}
			if port, err := strconv.ParseUint(f[1][strings.LastIndexByte(f[1], ':')+1:], 16, 16); err == nil {
				out[int(port)] = true
			}
		}
	}
	return out
}

// asker puts a question to the person at the terminal.
type asker func(question, def string) (string, error)

// firstChoices asks the two things that no scan can find out. Both can be changed later in the
// browser, so a failure is reported but does not stop the installation.
func firstChoices(ctx context.Context, c *client.Client, name, password, pack string, ask asker) error {
	if pack == "" && ask == nil {
		return nil
	}
	c.Patient()
	if err := c.Do(ctx, "POST", "/login", map[string]string{"name": name, "password": password, "code": ""}, nil); err != nil {
		return err
	}
	defer c.Do(context.WithoutCancel(ctx), "POST", "/logout", nil, nil)
	if pack == "" {
		a, err := ask(tr("Will someone look at the alerts every day? Then more rules are worth it, they are a download of 3 MB. [y/N] "), "n")
		if err != nil {
			return err
		}
		if yes(a) {
			pack = ruleset.Balanced
		}
	}
	if pack != "" && pack != ruleset.Basic {
		if err := c.Do(ctx, "PUT", "/packs", map[string]string{"pack": pack}, nil); err != nil {
			say("The rules were not added: %s\nYou can choose them later on the Rules page.", err)
		} else {
			say("The rules were added.")
		}
	}
	for ask != nil {
		address, err := ask(tr("Webhook address for messages in Slack, Discord, Mattermost, Telegram or ntfy (Enter for none): "), "")
		if err != nil {
			return err
		}
		if address == "" {
			return nil
		}
		err = c.Do(ctx, "PATCH", "/settings", map[string]string{"webhook": address}, nil)
		if err == nil {
			if err = c.Do(ctx, "POST", "/settings/webhook/test", nil, nil); err == nil {
				say("A test message was sent.")
				return nil
			}
			err = errors.Join(err, c.Do(ctx, "PATCH", "/settings", map[string]string{"webhook": ""}, nil))
		}
		say("That did not work: %s", err)
	}
	return nil
}
