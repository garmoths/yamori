package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"yamori/internal/console"
	"yamori/internal/detect"
	"yamori/internal/live"
	"yamori/internal/logs"
	"yamori/internal/notify"
	"yamori/internal/ship"
	"yamori/internal/sigma"
)

// localFlags are shared by the commands that read this machine's logs without a server.
type localFlags struct {
	*flag.FlagSet
	rules, extra *string
	since        *time.Duration
}

func newLocalFlags(name string) localFlags {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.Usage = func() {
		fmt.Fprintf(f.Output(), "Usage: yamori %s [flags] [journal | file | format=file ...]\n\nWithout files, the logs of this machine are found by themselves.\n\n", name)
		f.PrintDefaults()
	}
	return localFlags{f, f.String("rules", "", "rule directory (default: bundled rules)"), f.String("extra-rules", "", extraHelp),
		f.Duration("since", 24*time.Hour, "how far to look back first")}
}

// begin starts reading and returns once the past has been checked, or ctx ends.
func (f localFlags) begin(ctx context.Context, onAlert func(detect.Alert)) (m *live.Monitor, sources []logs.Source, failed <-chan error, err error) {
	if sources, err = localSources(f.Args()); err != nil {
		return nil, nil, nil, err
	}
	engine, err := loadRules(*f.rules, *f.extra)
	if err != nil {
		return nil, nil, nil, err
	}
	m = live.New(engine)
	m.Host, _ = os.Hostname()
	m.Since = time.Now().Add(-*f.since)
	m.OnAlert = onAlert

	var past sync.WaitGroup
	past.Add(1) // until the files are known
	read := func(ctx context.Context, format, path string) (err error) {
		done := sync.OnceFunc(past.Done)
		defer done()
		sink := func(b []byte) { m.Add(format, b) }
		if path == "" {
			quiet := time.AfterFunc(2*time.Second, done) // journalctl does not say when it has caught up
			defer quiet.Stop()
			j := &ship.Journal{Shipper: ship.Shipper{Sink: func(b []byte) { sink(b); quiet.Reset(time.Second) }, Poll: 300 * time.Millisecond}, Since: m.Since}
			return j.Run(ctx)
		}
		s := &ship.Shipper{Path: path, Start: offsetOf(path, format, m.Since), Sink: sink, Idle: done, Poll: 300 * time.Millisecond}
		return s.Run(ctx)
	}
	out := make(chan error, 1)
	go func() {
		out <- followFiles(ctx, sources, func(n int) { past.Add(n); past.Done() }, func(ctx context.Context, format, path string) error {
			err := read(ctx, format, path)
			if errors.Is(err, fs.ErrPermission) {
				err = fmt.Errorf("%w (try again with sudo)", err)
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "yamori:", err)
			}
			return err
		})
	}()
	ready := make(chan struct{})
	go func() { past.Wait(); close(ready) }()
	select {
	case <-ready:
	case <-ctx.Done():
	case err := <-out:
		if err == nil {
			err = ctx.Err()
		}
		return m, sources, nil, errors.Join(errors.New("no log could be read"), err)
	}
	return m, sources, out, nil
}

func levelFlag(f *flag.FlagSet, def string) func() (int, error) {
	level := f.String("level", def, "lowest severity to show: "+strings.Join(sigma.Levels, ", "))
	return func() (int, error) {
		n := slices.Index(sigma.Levels, *level)
		if n < 0 {
			return 0, fmt.Errorf("unknown severity %q", *level)
		}
		return n, nil
	}
}

// watch prints attacks on this machine as they happen. check stops after looking at the past.
func watch(name string, args []string) error {
	f := newLocalFlags(name)
	once := name == "check"
	level := levelFlag(f.FlagSet, "medium")
	asJSON := f.Bool("json", false, "write one JSON object per alert")
	hookFile := new(string)
	if !once {
		hookFile = f.String("webhook-file", "", "file holding a Slack, Mattermost, Discord, Telegram or ntfy address for new alerts")
	}
	if err := f.Parse(args); err != nil {
		return err
	}
	least, err := level()
	if err != nil {
		return err
	}
	ctx, stop := untilStopped()
	defer stop()
	var hook *notify.Webhook
	if *hookFile != "" {
		address, err := os.ReadFile(*hookFile)
		if err != nil {
			return err
		}
		if hook, err = notify.New(string(address), sigma.Levels[least]); err != nil {
			return err
		}
		go hook.Run(ctx)
	}
	p := console.NewPrinter(os.Stdout)
	var mu sync.Mutex
	watching := false
	show := func(a detect.Alert) {
		if *asJSON {
			b, _ := json.Marshal(a)
			fmt.Printf("%s\n", b)
			return
		}
		fmt.Println(p.Alert(a, terminalWidth()))
	}
	shown := map[string]bool{}
	m, sources, failed, err := f.begin(ctx, func(a detect.Alert) {
		mu.Lock()
		defer mu.Unlock()
		if !watching || slices.Index(sigma.Levels, a.Level) < least {
			return
		}
		// An attack that goes on is mentioned again at 10, 100, 1000 and so on.
		if shown[a.ID] && strings.Trim(fmt.Sprint(a.Count), "0") != "1" {
			return
		}
		shown[a.ID] = true
		show(a)
		if hook != nil {
			hook.Add([]detect.Alert{a})
		}
	})
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return nil
	}
	mu.Lock()
	past, _, err := m.Alerts(ctx)
	if err != nil {
		mu.Unlock()
		return err
	}
	slices.Reverse(past) // oldest first, so that the newest is next to the prompt
	found := 0
	all, unread := m.Lines()
	if !*asJSON {
		fmt.Printf(p.T("Checked %d lines from the last %s.")+"\n", all, short(*f.since))
		if unread > 0 {
			fmt.Printf(p.T("%d of them could not be read.")+"\n", unread)
		}
	}
	for _, a := range past {
		if slices.Index(sigma.Levels, a.Level) < least {
			continue
		}
		if found++; found == 1 && !*asJSON {
			fmt.Printf("\n%s\n", p.T("Found so far:"))
		}
		shown[a.ID] = true
		show(a.Alert)
	}
	if found == 0 && !*asJSON {
		fmt.Println(p.T("Nothing suspicious so far."))
	}
	if once {
		mu.Unlock()
		if found > 0 {
			return errFound
		}
		return nil
	}
	if !*asJSON {
		fmt.Printf("\n%s\n", p.Paint(fmt.Sprintf(p.T("Watching %s for attacks. Stop with Ctrl-C."), sourceNames(sources)), console.Dim))
	}
	watching = true
	mu.Unlock()
	select {
	case err = <-failed:
		return err
	case <-ctx.Done():
		return nil
	}
}

// errFound makes "yamori check" useful in scripts: it ends with status 3 if something was found.
var errFound = errors.New("findings")
