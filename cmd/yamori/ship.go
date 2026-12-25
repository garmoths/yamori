package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"yamori/internal/client"
	"yamori/internal/logs"
	"yamori/internal/parse"
	"yamori/internal/ship"
)

func shipLogs(args []string) error {
	f := flag.NewFlagSet("ship", flag.ContinueOnError)
	server := f.String("url", "http://127.0.0.1:8787", "server address")
	format := f.String("format", "", "format of files named without one (default: recognized by content): "+parse.Names)
	pin := f.String("pin", "", "key of a server that made its own certificate, sha256//...")
	tokenFile := f.String("token-file", "", "file holding the ingest token (default: YAMORI_TOKEN)")
	stateDir := f.String("state", "ship-state", "directory that remembers positions")
	journal := f.Bool("journal", false, "send the systemd journal, the same as naming \"journal\" as a file")
	f.Usage = func() {
		fmt.Fprintf(f.Output(), "Usage: yamori ship [flags] journal | file | format=file ...\n\nA file may be a pattern such as nginx=/var/log/nginx/*access.log, in quotes.\n\n")
		f.PrintDefaults()
	}
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() == 0 && !*journal {
		return errors.New("name at least one log file, or use -journal")
	}
	if _, ok := parse.Lookup(*format); *format != "" && !ok {
		return errors.New("unknown -format")
	}
	token := os.Getenv("YAMORI_TOKEN")
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			return err
		}
		token = string(b)
	}
	if token = strings.TrimSpace(token); token == "" {
		return errors.New("set YAMORI_TOKEN or -token-file")
	}
	sources, err := localSources(f.Args())
	if err != nil && f.NArg() > 0 {
		return err
	}
	if f.NArg() == 0 {
		sources = nil
	}
	if *journal {
		sources = append(sources, logs.Source{Format: "journald"})
	}
	for i := range sources {
		sources[i].Format = cmp.Or(sources[i].Format, *format)
	}
	return deliver(*server, *pin, token, *stateDir, sources)
}

// deliver sends logs to a server until it is stopped.
func deliver(server, pin, token, stateDir string, sources []logs.Source) error {
	ctx, stop := untilStopped()
	defer stop()
	return deliverUntil(ctx, server, pin, token, stateDir, sources)
}

func deliverUntil(ctx context.Context, server, pin, token, stateDir string, sources []logs.Source) error {
	address, err := client.Address(server)
	if err != nil {
		return err
	}
	web := client.HTTP(pin, 30*time.Second)
	go ship.Heartbeat(ctx, web, address+"/api/v1/heartbeat", token, 30*time.Second)
	return followFiles(ctx, sources, nil, func(ctx context.Context, format, path string) error {
		s := ship.Shipper{Path: path, URL: address + "/api/v1/ingest?" + url.Values{"format": {format}}.Encode(), Token: token, Client: web, Poll: 500 * time.Millisecond}
		if path == "" {
			s.StateFile = filepath.Join(stateDir, "journal.json")
			return (&ship.Journal{Shipper: s}).Run(ctx)
		}
		sum := sha256.Sum256([]byte(path))
		s.StateFile = filepath.Join(stateDir, hex.EncodeToString(sum[:8])+".json")
		err := s.Run(ctx)
		if err != nil {
			slog.Error("log is no longer sent", "file", path, "err", err)
		}
		return err
	})
}
