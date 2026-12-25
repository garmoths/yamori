package main

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"yamori/internal/detect"
	"yamori/internal/event"
	"yamori/internal/evtx"
	"yamori/internal/logs"
	"yamori/internal/parse"
	"yamori/internal/sigma"
)

// scan checks files without a server, for example logs copied from a suspicious machine.
func scan(args []string) error {
	f := flag.NewFlagSet("scan", flag.ContinueOnError)
	dir := f.String("rules", "", "rule directory (default: bundled rules)")
	extra := f.String("extra-rules", "", extraHelp)
	level := f.String("level", "low", "lowest severity to show: "+strings.Join(sigma.Levels, ", "))
	format := f.String("format", "", "format of files that do not end in .evtx (default: recognized by content): "+parse.Names)
	asJSON := f.Bool("json", false, "write one JSON object per finding")
	if err := f.Parse(args); err != nil {
		return err
	}
	least := slices.Index(sigma.Levels, *level)
	if least < 0 {
		return fmt.Errorf("unknown severity %q", *level)
	}
	if _, ok := parse.Lookup(*format); *format != "" && !ok {
		return fmt.Errorf("format must be %s", parse.Names)
	}
	if f.NArg() == 0 {
		return errors.New("name the files or directories to scan")
	}
	engine, err := loadRules(*dir, *extra)
	if err != nil {
		return err
	}
	type input struct{ path, format string }
	var files []input
	unknown := 0
	for _, root := range f.Args() {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() || p != root && !isEVTX(p) && !isText(p) {
				return err
			}
			in := input{p, *format}
			if !isEVTX(p) && in.format == "" {
				if in.format = logs.GuessFile(p); in.format == "" && p != root { // below a directory it need not be a log
					unknown++
					return nil
				}
				in.format = cmp.Or(in.format, "syslog")
			}
			files = append(files, in)
			return nil
		})
		if err != nil {
			return err
		}
	}
	events, hits, damaged := 0, 0, 0
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for _, in := range files {
		p := in.path
		found, n, bad, err := scanFile(engine, p, in.format)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		events, damaged = events+n, damaged+bad
		found = slices.DeleteFunc(found, func(a detect.Alert) bool { return slices.Index(sigma.Levels, a.Level) < least })
		if len(found) == 0 {
			continue
		}
		hits++
		if !*asJSON {
			fmt.Fprintf(out, "\n%s\n", p)
		}
		for _, a := range found {
			if *asJSON {
				b, err := json.Marshal(struct {
					File string `json:"file"`
					detect.Alert
				}{p, a})
				if err != nil {
					return err
				}
				fmt.Fprintf(out, "%s\n", b)
				continue
			}
			fmt.Fprintf(out, "  %-13s %s  %s (%d) %s\n", a.Level, a.FirstSeen.Format(time.DateTime), a.Title, a.Count, a.Host)
		}
	}
	if err := out.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "\n%d files, %d events, findings in %d files\n", len(files), events, hits)
	if unknown > 0 {
		fmt.Fprintf(os.Stderr, "%d text files were left out because their format is unknown, name it with -format\n", unknown)
	}
	if damaged > 0 {
		fmt.Fprintf(os.Stderr, "%d damaged or unreadable records were skipped\n", damaged)
	}
	return nil
}

func isText(p string) bool {
	name := strings.TrimSuffix(strings.ToLower(filepath.Base(p)), ".gz")
	name = strings.TrimRight(name, ".-0123456789") // rotated copies
	return slices.Contains([]string{".json", ".jsonl", ".ndjson", ".log", ".txt"}, filepath.Ext(name)) ||
		slices.Contains([]string{"messages", "secure", "syslog", "access_log", "maillog"}, name)
}

func isEVTX(p string) bool { return strings.EqualFold(filepath.Ext(p), ".evtx") }

// scanFile returns one entry per finding, most severe first. Each file gets its own detector,
// so that correlations do not mix unrelated files.
func scanFile(e *sigma.Engine, p, format string) (found []detect.Alert, events, damaged int, err error) {
	var read iter.Seq2[*event.Event, error]
	if isEVTX(p) {
		in, err := os.Open(p)
		if err != nil {
			return nil, 0, 0, err
		}
		defer in.Close()
		read = records(in)
	} else {
		in, err := logs.Open(p)
		if err != nil {
			return nil, 0, 0, err
		}
		defer in.Close()
		read = lines(in, format)
	}
	d, latest := detect.New(e), map[string]detect.Alert{}
	for ev, bad := range read {
		if errors.Is(bad, evtx.ErrFormat) {
			return nil, 0, 0, bad
		}
		if bad != nil {
			damaged++
			continue
		}
		events++
		for _, a := range d.Process(ev) {
			latest[a.ID] = a
		}
	}
	for _, a := range latest {
		found = append(found, a)
	}
	slices.SortFunc(found, func(a, b detect.Alert) int {
		return cmp.Or(slices.Index(sigma.Levels, b.Level)-slices.Index(sigma.Levels, a.Level), a.FirstSeen.Compare(b.FirstSeen), cmp.Compare(a.Title, b.Title))
	})
	return found, events, damaged, nil
}

func records(in *os.File) iter.Seq2[*event.Event, error] {
	return func(yield func(*event.Event, error) bool) {
		now := time.Now()
		for r, err := range evtx.Read(in) {
			var ev *event.Event
			if err == nil {
				if ev, err = parse.WindowsRecord(r.Time, r.System, r.Data); err == nil {
					parse.Finish(ev, now)
				}
			}
			if !yield(ev, err) {
				return
			}
		}
	}
}

func lines(in io.Reader, format string) iter.Seq2[*event.Event, error] {
	return func(yield func(*event.Event, error) bool) {
		s := bufio.NewScanner(in)
		s.Buffer(nil, parse.MaxLine+2)
		for s.Scan() {
			ev, err := parse.Line(format, s.Text(), time.Now())
			if !errors.Is(err, parse.ErrEmpty) && !yield(ev, err) {
				return
			}
		}
		if s.Err() != nil {
			yield(nil, s.Err())
		}
	}
}
