package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"nazar/internal/parse"
	"nazar/internal/ship"
)

func shipLogs(args []string) error {
	f := flag.NewFlagSet("ship", flag.ContinueOnError)
	server := f.String("url", "http://127.0.0.1:8787", "server address")
	format := f.String("format", "syslog", parse.Names)
	tokenFile := f.String("token-file", "", "file holding the ingest token (default: NAZAR_TOKEN)")
	stateDir := f.String("state", "ship-state", "directory that remembers positions")
	journal := f.Bool("journal", false, "send the systemd journal, alone or in addition to files")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() == 0 && !*journal {
		return errors.New("name at least one log file, or use -journal")
	}
	if _, ok := parse.Lookup(*format); !ok {
		return errors.New("unknown -format")
	}
	token := os.Getenv("NAZAR_TOKEN")
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			return err
		}
		token = string(b)
	}
	if token = strings.TrimSpace(token); token == "" {
		return errors.New("set NAZAR_TOKEN or -token-file")
	}
	u, err := url.Parse(*server)
	if err != nil || u.Host == "" {
		return errors.New("invalid -url")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if local := u.Hostname() == "localhost" || err == nil && ip.IsLoopback(); u.Scheme != "https" && (u.Scheme != "http" || !local) {
		return errors.New("refusing to send logs and the token without TLS: use an https address")
	}
	beat := u.JoinPath("api/v1/heartbeat").String()
	u = u.JoinPath("api/v1/ingest")
	target := func(format string) string {
		q := *u
		q.RawQuery = url.Values{"format": {format}}.Encode()
		return q.String()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// A redirect could carry the token to another host.
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	go ship.Heartbeat(ctx, client, beat, token, 30*time.Second)
	var wg sync.WaitGroup
	errs := make([]error, f.NArg()+1)
	follow := func(i int, run func(context.Context) error) {
		wg.Go(func() {
			if errs[i] = run(ctx); errs[i] != nil {
				stop()
			}
		})
	}
	if *journal {
		j := &ship.Journal{Shipper: ship.Shipper{StateFile: filepath.Join(*stateDir, "journal.json"),
			URL: target("journald"), Token: token, Client: client, Poll: 500 * time.Millisecond}}
		follow(f.NArg(), j.Run)
	}
	for i, p := range f.Args() {
		abs, err := filepath.Abs(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(abs))
		s := &ship.Shipper{Path: abs, StateFile: filepath.Join(*stateDir, hex.EncodeToString(sum[:8])+".json"),
			URL: target(*format), Token: token, Client: client, Poll: 500 * time.Millisecond}
		follow(i, s.Run)
	}
	wg.Wait()
	return errors.Join(errs...)
}
