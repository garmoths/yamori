package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"yamori/internal/logs"
	"yamori/internal/parse"
)

const lookAgain = 30 * time.Second // how often patterns are checked for new files

// localSources reads the arguments, or finds the logs of this machine if there are none.
func localSources(args []string) ([]logs.Source, error) {
	var out []logs.Source
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			return nil, fmt.Errorf("%s must stand before the files", a)
		}
		s := logs.Parse(a)
		if s.Path != "" {
			abs, err := filepath.Abs(s.Path)
			if err != nil {
				return nil, err
			}
			s.Path = abs
			if !strings.ContainsAny(abs, "*?[") { // a pattern may match later
				if info, err := os.Stat(abs); err != nil {
					return nil, err
				} else if info.IsDir() {
					return nil, fmt.Errorf("%s is a directory, name a pattern such as %s/*.log or use yamori scan", abs, abs)
				}
			}
		}
		out = append(out, s)
	}
	if len(args) == 0 {
		if out = logs.Find("/"); len(out) == 0 {
			return nil, errors.New("found no logs in the usual places, name a file: yamori watch /path/to/access.log")
		}
	}
	return out, nil
}

// followFiles runs read once for every file the sources stand for, also for files that appear
// later. It returns when ctx ends or every reader has failed. begun is called after the first
// round with the number of files.
func followFiles(ctx context.Context, sources []logs.Source, begun func(int), read func(ctx context.Context, format, path string) error) error {
	var wg sync.WaitGroup
	var mu sync.Mutex
	seen, errs, running := map[string]bool{}, []error(nil), 0
	ended := make(chan struct{}, 1)
	for first := true; ; first = false {
		for _, s := range sources {
			for _, p := range logs.Files(s.Path) {
				if seen[p] {
					continue
				}
				seen[p] = true
				mu.Lock()
				running++
				mu.Unlock()
				wg.Go(func() {
					format, err := s.Format, error(nil)
					if format == "" {
						format, err = fileFormat(ctx, p)
					}
					if err == nil {
						err = read(ctx, format, p)
					}
					mu.Lock()
					running--
					if err != nil && ctx.Err() == nil {
						errs = append(errs, err)
					}
					mu.Unlock()
					select {
					case ended <- struct{}{}:
					default:
					}
				})
			}
		}
		if first && begun != nil {
			begun(len(seen))
		}
		for waiting := true; waiting; {
			select {
			case <-ctx.Done():
				wg.Wait()
				return nil
			case <-time.After(lookAgain):
				waiting = false
			case <-ended:
				mu.Lock()
				if running == 0 && len(errs) > 0 {
					defer mu.Unlock()
					return errors.Join(errs...)
				}
				mu.Unlock()
			}
		}
	}
}

// fileFormat waits until a file has lines to judge by. An unknown format is treated as syslog,
// so that its lines are kept and reported as unreadable instead of being dropped in silence.
func fileFormat(ctx context.Context, path string) (string, error) {
	for {
		info, err := os.Stat(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		if err == nil && info.Size() > 0 {
			f, err := os.Open(path)
			if err != nil {
				return "", err
			}
			f.Close()
			if format := logs.GuessFile(path); format != "" {
				return format, nil
			}
			slog.Warn("unknown log format, reading it as syslog; name another one like nginx="+path, "file", path)
			return "syslog", nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// offsetOf finds roughly where a big log reaches a time, so that weeks of older lines are not
// read. It relies on lines being in order and returns 0 whenever a line has no readable time.
func offsetOf(path, format string, since time.Time) int64 {
	const small, slack = 32 << 20, 1 << 20
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() < small {
		return 0
	}
	lineAt := func(at int64) (start int64, when time.Time, ok bool) {
		r := bufio.NewReader(io.NewSectionReader(f, at, parse.MaxLine*2))
		skipped, err := r.ReadString('\n')
		if err != nil {
			return 0, when, false
		}
		line, err := r.ReadString('\n')
		if err != nil {
			return 0, when, false
		}
		ev, err := parse.Line(format, line, time.Now())
		if err != nil {
			return 0, when, false
		}
		return at + int64(len(skipped)), ev.Time, true
	}
	lo, hi := int64(0), info.Size()
	for hi-lo > slack {
		mid := lo + (hi-lo)/2
		start, when, ok := lineAt(mid)
		if !ok {
			return 0
		}
		if when.Before(since) {
			lo = start
		} else {
			hi = mid
		}
	}
	return lo
}

// short writes a duration the way people do.
func short(d time.Duration) string {
	s := d.String()
	s = strings.TrimSuffix(s, "0s")
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

func sourceNames(sources []logs.Source) string {
	var out []string
	for _, s := range sources {
		name := s.Path
		if name == "" {
			name = "systemd journal"
		}
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return strings.Join(out, ", ")
}
