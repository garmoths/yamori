package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"yamori/internal/api"
	"yamori/internal/auth"
	"yamori/internal/build"
	"yamori/internal/detect"
	"yamori/internal/disk"
	"yamori/internal/event"
	"yamori/internal/notify"
	"yamori/internal/parse"
	"yamori/internal/pipeline"
	"yamori/internal/receive"
	"yamori/internal/ruleset"
	"yamori/internal/selfcert"
	"yamori/internal/simulate"
	"yamori/internal/store"
)

type options struct {
	addr, data, rules, cert, key, proxies string
	extraRules                            string
	webhookFile, webhookLevel             string
	metrics, webDir                       string
	syslog, syslogTLS, syslogAllow        string
	retention, alertRetention             time.Duration
	queue                                 int
	maxSize                               float64 // GB
	secure, ownCert                       bool
	downloads                             string
	after                                 func(context.Context, *pipeline.Pipeline) // runs once listening
}

// setupFile holds the setup code while there are no users.
const setupFile = "setup-code"

func serve(args []string) error {
	var o options
	f := flag.NewFlagSet("serve", flag.ContinueOnError)
	f.StringVar(&o.addr, "addr", "127.0.0.1:8787", "listen address")
	f.StringVar(&o.data, "data", "data", "data directory")
	f.StringVar(&o.rules, "rules", "", "rule directory (default: bundled rules); SIGHUP reloads it")
	f.StringVar(&o.extraRules, "extra-rules", "", extraHelp)
	f.StringVar(&o.cert, "tls-cert", "", "TLS certificate file")
	f.StringVar(&o.key, "tls-key", "", "TLS key file")
	f.BoolVar(&o.ownCert, "tls-auto", false, "make a certificate; agents and terminals recognize it by its key, browsers warn once")
	f.StringVar(&o.downloads, "downloads", "", "directory with programs for other systems, such as yamori-linux-arm64, for machines that join (default: downloads below -data)")
	f.StringVar(&o.proxies, "trusted-proxies", "", "comma separated CIDRs whose X-Forwarded-For is trusted")
	f.BoolVar(&o.secure, "secure-cookies", false, "set when a proxy terminates TLS")
	f.StringVar(&o.webhookFile, "webhook-file", "", "file holding a Slack, Mattermost, Discord, Telegram or ntfy address for new alerts")
	f.StringVar(&o.webhookLevel, "webhook-level", "high", "lowest severity sent to the webhook")
	f.DurationVar(&o.retention, "retention", 30*24*time.Hour, "delete events older than this")
	f.Float64Var(&o.maxSize, "max-size", 10, "delete the oldest events when the database grows beyond this many gigabytes; 0 for no limit")
	f.DurationVar(&o.alertRetention, "alert-retention", 365*24*time.Hour, "delete resolved alerts older than this; open ones are kept")
	f.StringVar(&o.metrics, "metrics-addr", "", "serve Prometheus metrics, without sign-in, on this separate address")
	f.StringVar(&o.syslog, "syslog-addr", "", "receive syslog from network devices on this address, over UDP and TCP")
	f.StringVar(&o.syslogTLS, "syslog-tls-addr", "", "receive syslog over TLS on this address, with the same certificate")
	f.StringVar(&o.syslogAllow, "syslog-allow", "", "comma separated CIDRs that may send syslog; required, because syslog has no sign-in")
	f.IntVar(&o.queue, "queue", 100_000, "events held in memory before clients are told to retry")
	if err := f.Parse(args); err != nil {
		return err
	}
	return listen(o)
}

func listen(o options) error {
	ctx, stop := untilStopped()
	defer stop()
	return listenUntil(ctx, o)
}

func listenUntil(ctx context.Context, o options) error {
	if o.downloads == "" {
		o.downloads = filepath.Join(o.data, "downloads")
	}
	cfg := api.Config{SecureCookies: o.secure || o.cert != "" || o.ownCert, WebDir: o.webDir, Downloads: o.downloads,
		MaxBytes: int64(o.maxSize * (1 << 30)), Retention: o.retention}
	var err error
	var own *selfcert.Keeper
	if o.ownCert {
		if o.cert != "" {
			return errors.New("use either -tls-auto or -tls-cert")
		}
		if own, err = selfcert.Open(o.data); err != nil {
			return err
		}
		if cfg.Pin, err = own.Pin(); err != nil {
			return err
		}
	}
	if cfg.TrustedProxies, err = prefixes(o.proxies); err != nil {
		return err
	}
	var current func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	if own != nil {
		current = own.Certificate
	} else if o.cert != "" {
		files, err := selfcert.OpenFiles(o.cert, o.key)
		if err != nil {
			return err
		}
		current = files.Certificate
	}
	rcv, err := syslogConfig(o, current)
	if err != nil {
		return err
	}
	if host, _, err := net.SplitHostPort(o.addr); err != nil {
		return err
	} else if ip, err := netip.ParseAddr(host); !cfg.SecureCookies && host != "localhost" && (err != nil || !ip.IsLoopback()) {
		return errors.New("refusing to listen beyond this machine without TLS: use -tls-auto, or -tls-cert and -tls-key, or -secure-cookies behind a TLS proxy")
	}
	var hook *notify.Webhook
	if o.webhookFile != "" {
		address, err := os.ReadFile(o.webhookFile)
		if err != nil {
			return err
		}
		if hook, err = notify.New(string(address), o.webhookLevel); err != nil {
			return err
		}
		cfg.Forward = hook.Add
	}
	st, err := store.Open(o.data)
	if err != nil {
		return err
	}
	defer st.Close()
	manager, engine, err := ruleset.Load(context.Background(), ruleFS(o.rules), st, paths(o.extraRules)...)
	if err != nil {
		return fmt.Errorf("rules: %w", err)
	}
	if has, err := st.HasUsers(context.Background()); err != nil {
		return err
	} else if !has {
		cfg.SetupCode = auth.SetupCode()
		file := filepath.Join(o.data, setupFile) // for "yamori install", which runs as root
		if err := os.WriteFile(file, []byte(cfg.SetupCode), 0o600); err != nil {
			return err
		}
		cfg.OnSetup = func() { os.Remove(file) }
		defer os.Remove(file)
	}

	srv := api.New(cfg, st)
	if hook != nil {
		hook.Outbox = srv.Outbox()
		quit, done := context.WithCancel(context.Background())
		var running sync.WaitGroup
		running.Go(func() { hook.Run(quit) })
		defer running.Wait()
		defer done()
	}
	defer srv.FinishNotifications() // after the pipeline closes, which can raise the last alerts
	det := detect.New(engine)
	evs, open, err := st.Recent(context.Background(), time.Now().Add(-time.Hour), 20_000)
	if err != nil {
		return err
	}
	det.Warm(evs, open) // an attack in progress goes on where it was
	pipe := pipeline.New(det, st, o.queue, srv.Notify)
	defer pipe.Close() // runs before st.Close, so queued events are stored
	if err := srv.Attach(pipe, manager); err != nil {
		return err
	}

	if rcv.Addr != "" || rcv.TLSAddr != "" {
		r, err := receive.Listen(rcv, func(evs []*event.Event) error { _, err := pipe.Submit(evs); return err })
		if err != nil {
			return fmt.Errorf("syslog: %w", err)
		}
		defer r.Close() // before the pipeline closes, so received messages are stored
		srv.UseSyslog(r)
		slog.Info("receiving syslog", "addrs", r.Addrs())
	}

	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go reload(ctx, manager)
	go manager.Watch(ctx, time.Hour)
	go retain(ctx, st, o.retention, o.alertRetention)
	if cfg.MaxBytes > 0 {
		go limit(ctx, st, cfg.MaxBytes, time.Minute)
	}
	go srv.WatchDisk(ctx, time.Minute, disk.Space)
	go srv.WatchLists(ctx, time.Minute)
	go srv.WatchAgents(ctx, 30*time.Second, 5*time.Minute)

	hs := &http.Server{Handler: srv, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 60 * time.Second,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10}
	hs.RegisterOnShutdown(srv.Shutdown)
	ln, err := net.Listen("tcp", o.addr)
	if err != nil {
		return err
	}
	failed := make(chan error, 1)
	go func() {
		if current != nil {
			hs.TLSConfig = &tls.Config{GetCertificate: current, MinVersion: tls.VersionTLS12}
			failed <- hs.ServeTLS(ln, "", "")
		} else {
			failed <- hs.Serve(ln)
		}
	}()
	if o.metrics != "" {
		mln, err := net.Listen("tcp", o.metrics)
		if err != nil {
			return errors.Join(err, hs.Close())
		}
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", srv.Metrics())
		ms := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
		defer ms.Close()
		go ms.Serve(mln)
	}
	if cfg.SetupCode != "" {
		fmt.Printf("\nNo users yet. Open %s in a browser and create the first administrator with this setup code: %s\n\n", build.Name, cfg.SetupCode)
	}
	slog.Info("listening", "version", build.Number, "addr", ln.Addr().String(), "rules", len(engine.Rules), "correlations", len(engine.Correlations))
	if cfg.Pin != "" {
		slog.Info("own certificate", "key", cfg.Pin)
	}
	if o.after != nil {
		go o.after(ctx, pipe)
	}
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	slog.Info("shutting down")
	end, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return hs.Shutdown(end)
}

func prefixes(list string) (out []netip.Prefix, err error) {
	for _, p := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' }) {
		pre, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, err
		}
		out = append(out, pre)
	}
	return out, nil
}

func syslogConfig(o options, current func(*tls.ClientHelloInfo) (*tls.Certificate, error)) (c receive.Config, err error) {
	c = receive.Config{Addr: o.syslog, TLSAddr: o.syslogTLS}
	if c.Addr == "" && c.TLSAddr == "" {
		return c, nil
	}
	if c.Allow, err = prefixes(o.syslogAllow); err != nil {
		return c, err
	}
	if len(c.Allow) == 0 {
		return c, errors.New("syslog has no sign-in: name the networks of your devices with -syslog-allow, for example 10.0.5.0/24")
	}
	if c.TLSAddr != "" {
		if current == nil {
			return c, errors.New("-syslog-tls-addr needs -tls-auto, or -tls-cert and -tls-key")
		}
		c.TLS = &tls.Config{GetCertificate: current, MinVersion: tls.VersionTLS12}
	}
	return c, nil
}

// reload swaps in new rules on SIGHUP and keeps the old ones if any file is invalid.
func reload(ctx context.Context, m *ruleset.Manager) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
			if err := m.Reload(ctx); err != nil {
				slog.Error("rules not reloaded", "err", err)
				continue
			}
			slog.Info("rules reloaded")
		}
	}
}

func retain(ctx context.Context, st *store.Store, keep, keepAlerts time.Duration) {
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		if n, err := st.Purge(ctx, time.Now().Add(-keep)); err != nil && ctx.Err() == nil {
			slog.Error("retention failed", "err", err)
		} else if n > 0 {
			slog.Info("old events deleted", "count", n)
		}
		if err := st.PurgeAlerts(ctx, time.Now().Add(-keepAlerts)); err != nil && ctx.Err() == nil {
			slog.Error("retention failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// limit keeps the database from filling the disk.
func limit(ctx context.Context, st *store.Store, bytes int64, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		if n, err := st.Shrink(ctx, bytes); err != nil && ctx.Err() == nil {
			slog.Error("old events not deleted", "err", err)
		} else if n > 0 {
			slog.Warn("size limit reached, oldest events deleted", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// demo runs a throwaway instance: a day of history with two intrusions, then live traffic.
func demo(args []string) error {
	f := flag.NewFlagSet("demo", flag.ContinueOnError)
	addr := f.String("addr", "127.0.0.1:8787", "listen address")
	extra := f.String("extra-rules", "", extraHelp)
	syslog := f.String("syslog-addr", "", "also receive syslog from this machine, for example on 127.0.0.1:5514")
	webDir := f.String("web", "", "serve the interface from this directory instead of the built-in copy (for development)")
	if err := f.Parse(args); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "yamori-demo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	st, err := store.Open(dir)
	if err != nil {
		return err
	}
	pw := os.Getenv("YAMORI_DEMO_PASSWORD")
	if pw == "" {
		pw = auth.NewToken("")[:20]
		fmt.Printf("Sign in as admin with password %s\n", pw)
	}
	// A short password chosen for the demo is fine only while nobody else can reach it.
	host, _, err := net.SplitHostPort(*addr)
	if err != nil {
		return err
	}
	if ip, err := netip.ParseAddr(host); host != "localhost" && (err != nil || !ip.IsLoopback()) {
		return errors.New("the demo only runs on this machine: use an address such as 127.0.0.1:8787")
	}
	err = errors.Join(st.AddUser(context.Background(), "admin", auth.HashPassword(pw), "admin"),
		st.Audit(context.Background(), "cli", "user.create", "admin", "admin", ""),
		st.SaveThreatList(context.Background(), "demo-feed", []string{"203.0.113.0/24"}, "admin"), st.Close())
	if err != nil {
		return err
	}
	return listen(options{addr: *addr, extraRules: *extra, syslog: *syslog, syslogAllow: "127.0.0.0/8", webDir: *webDir, data: dir, retention: 30 * 24 * time.Hour, alertRetention: 365 * 24 * time.Hour, maxSize: 1, queue: 100_000, after: traffic})
}

func traffic(ctx context.Context, p *pipeline.Pipeline) {
	r := rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 0))
	send := func(lines []simulate.Line) {
		evs := make([]*event.Event, 0, len(lines))
		for _, l := range lines {
			if ev, err := parse.Line(l.Format, l.Text, time.Now()); err == nil {
				evs = append(evs, ev)
			}
		}
		for ctx.Err() == nil {
			if _, err := p.Submit(evs); !errors.Is(err, pipeline.ErrFull) {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	now := time.Now()
	const history = 20_000
	at := now.Add(-24 * time.Hour)
	attacks := []time.Time{now.Add(-17 * time.Hour), now.Add(-5 * time.Hour)}
	var batch []simulate.Line
	for range history {
		at = at.Add(24 * time.Hour / history)
		batch = append(batch, simulate.Benign(r, at))
		if len(attacks) > 0 && at.After(attacks[0]) {
			batch, attacks = append(batch, simulate.Attack(r, attacks[0])...), attacks[1:]
		}
		if len(batch) >= 1000 {
			send(batch)
			batch = nil
		}
	}
	send(batch)
	tick := time.NewTicker(400 * time.Millisecond)
	defer tick.Stop()
	for n := 1; ; n++ {
		select {
		case <-ctx.Done():
			return
		case t := <-tick.C:
			send([]simulate.Line{simulate.Benign(r, t)})
			if n%150 == 50 { // roughly once a minute, starting after 20 seconds
				send(simulate.Attack(r, t))
			}
		}
	}
}
