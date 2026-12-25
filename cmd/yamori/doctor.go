package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"yamori/internal/build"
	"yamori/internal/client"
	"yamori/internal/console"
	"yamori/internal/disk"
	"yamori/internal/logs"
)

// finding is the result of one check. help says what to do about it.
type finding struct {
	name, detail, help string
	bad                bool
	note               bool // worth knowing, but nothing is broken
}

func show(p console.Printer, list []finding) (bad bool) {
	for _, c := range list {
		mark := p.Paint("✓", console.Good)
		if c.bad {
			mark, bad = p.Paint("✗", console.Bad), true
		} else if c.note {
			mark = "!"
		}
		fmt.Println(mark, console.Fit(tr(c.name), 24), console.Clean(c.detail))
		if (c.bad || c.note) && c.help != "" {
			fmt.Println("  " + console.Fit("", 24) + " " + p.Paint(tr(c.help), console.Dim))
		}
	}
	return bad
}

// doctor looks for the usual reasons why something does not work and says how to fix them.
func doctor(args []string) error {
	f := flag.NewFlagSet("doctor", flag.ContinueOnError)
	if err := f.Parse(args); err != nil {
		return err
	}
	ctx, stop := untilStopped()
	defer stop()
	fmt.Println(build.String())
	m, err := thisMachine()
	if err != nil {
		m.root = "/" // without systemd or sudo only some checks are possible
	}
	if show(console.NewPrinter(os.Stdout), m.examine(ctx)) {
		return errFound
	}
	return nil
}

func (m machine) examine(ctx context.Context) (out []finding) {
	add := func(f finding) { out = append(out, f) }
	exists := func(p string) bool { _, err := os.Stat(m.path(p)); return err == nil }
	service := func(name, unit, log string) bool {
		if !exists(units+unit) || m.run == nil {
			return false
		}
		if m.run("systemctl", "is-active", "--quiet", unit) != nil {
			add(finding{name, tr("not running"), log, true, false})
		} else {
			add(finding{name: name, detail: tr("running")})
		}
		return true
	}

	if sources := logs.Find(m.root); len(sources) == 0 && runtime.GOOS != "linux" {
		// Other systems keep their logs elsewhere, so this is no fault.
	} else if len(sources) == 0 {
		add(finding{"Logs", tr("none found in the usual places"), "Name a file, for example: yamori check /path/to/access.log", true, false})
	} else {
		locked := ""
		for _, s := range sources {
			for _, p := range logs.Files(m.path(s.Path)) {
				if s.Path == "" {
					break
				}
				if f, err := os.Open(p); errors.Is(err, os.ErrPermission) {
					locked = p
				} else if err == nil {
					f.Close()
				}
			}
		}
		if locked != "" {
			add(finding{"Logs", fmt.Sprintf(tr("%s cannot be read"), locked), "Run this with sudo.", true, false})
		} else {
			add(finding{name: "Logs", detail: sourceNames(sources)})
		}
	}

	if service("Server", "yamori.service", "See the reason with: journalctl -u yamori") {
		if free, total, err := disk.Space(m.path(serverData)); err == nil {
			add(finding{"Disk", fmt.Sprintf(tr("%.1f GB free of %.1f GB"), float64(free)/(1<<30), float64(total)/(1<<30)),
				"Make room, or lower -max-size in yamori.service.", disk.Low(free, total), false})
		}
		copies, _ := filepath.Glob(m.path("/var/backups/yamori/*"))
		var last time.Time
		for _, c := range copies {
			if info, err := os.Stat(c); err == nil && info.ModTime().After(last) {
				last = info.ModTime()
			}
		}
		if last.IsZero() {
			add(finding{"Backup", tr("none yet"), "Make one now: sudo systemctl start yamori-backup", true, false})
		} else {
			add(finding{"Backup", last.Format("2006-01-02 15:04"), "The daily backup did not run, see: journalctl -u yamori-backup", time.Since(last) > 49*time.Hour, false})
		}
	}

	if service("Agent", "yamori-agent.service", "See the reason with: journalctl -u yamori-agent") {
		c, err := m.agent()
		var res *http.Response
		if err == nil {
			res, err = c.call(ctx, "POST", "/api/v1/heartbeat", 5*time.Second)
		}
		switch {
		case errors.Is(err, client.ErrPin):
			add(finding{"Connection", err.Error(), "The server has another key. If it was set up again, join again: yamori invite", true, false})
		case err != nil:
			add(finding{"Connection", err.Error(), "Check that the server runs and that port 8787 is open.", true, false})
		default:
			res.Body.Close()
			add(finding{name: "Connection", detail: c.address})
			if theirs := res.Header.Get("Yamori-Version"); theirs != build.Number {
				add(finding{"Version", fmt.Sprintf(tr("the server has %s"), theirs), "Run: sudo yamori update", true, false})
			}
			if at, err := http.ParseTime(res.Header.Get("Date")); err == nil {
				if off := time.Since(at).Abs(); off > 2*time.Minute {
					add(finding{"Clock", fmt.Sprintf(tr("differs from the server by %s"), off.Round(time.Second)), "Turn on time synchronization: sudo timedatectl set-ntp true", true, false})
				}
			}
		}
	}

	if profile, err := client.Load(); err == nil {
		c := client.New(profile)
		if err := c.Do(ctx, "GET", "/me", nil, nil); err != nil {
			help := "Check that the server runs and that port 8787 is open."
			if e := (*client.Error)(nil); errors.As(err, &e) {
				help = "Sign in again with: yamori connect"
			}
			add(finding{"Terminal", err.Error(), help, true, false})
		} else {
			add(finding{name: "Terminal", detail: fmt.Sprintf(tr("connected to %s"), c.Name())})
		}
	}
	return out
}
