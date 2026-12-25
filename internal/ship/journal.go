package ship

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// journalFields is all the server reads from an entry. Leaving out the rest saves most of the traffic.
const journalFields = "MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_HOSTNAME,_EXE,_COMM,_CMDLINE,_SYSTEMD_UNIT,_PID,_UID"

// Journal follows the systemd journal through journalctl. The journal has no byte offsets, so
// the entries are numbered as if they were appended to one endless file. Its cursor and the
// offset are saved together after each accepted batch. After a crash journalctl prints the
// same entries again and they get the same offsets, so the server recognizes the repeats.
type Journal struct {
	Shipper
	Command func(ctx context.Context, args ...string) *exec.Cmd // nil for the real journalctl
	Since   time.Time                                           // where a new journal begins, now if zero

	cursor string
	since  int64 // where to begin while there is no cursor, in Unix seconds
}

// Run blocks until ctx ends, the server rejects the credentials or journalctl cannot be started.
func (j *Journal) Run(ctx context.Context) error {
	if j.Command == nil {
		j.Command = func(ctx context.Context, args ...string) *exec.Cmd {
			return exec.CommandContext(ctx, "journalctl", args...)
		}
	}
	j.Path = "systemd journal"
	if st, ok := load(j.StateFile); ok && (st.Cursor != "" || st.Since > 0) {
		j.stream, j.offset, j.cursor, j.since = st.Stream, st.Offset, st.Cursor, st.Since
	} else {
		// Saved before anything is read, so that nothing between now and the first batch is lost.
		j.stream, j.offset, j.cursor, j.since = newStream(), 0, "", time.Now().Unix()
		if !j.Since.IsZero() {
			j.since = j.Since.Unix()
		}
		if err := j.remember(); err != nil {
			return err
		}
	}
	for delay := time.Second; ; delay = min(delay*2, maxDelay) {
		before := j.offset
		err := j.follow(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, errRejected) || errors.Is(err, exec.ErrNotFound) {
			return err
		}
		if j.offset > before {
			delay = time.Second
		}
		slog.Warn("journalctl ended, will restart", "err", err)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
	}
}

func (j *Journal) remember() error {
	return store(j.StateFile, state{Stream: j.stream, Offset: j.offset, Cursor: j.cursor, Since: j.since})
}

// follow runs journalctl once and delivers what it prints.
func (j *Journal) follow(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// --all keeps long fields, which are otherwise printed as null.
	args := []string{"--output=json", "--output-fields=" + journalFields, "--all", "--follow", "--no-tail", "--quiet"}
	if j.cursor != "" {
		args = append(args, "--after-cursor="+j.cursor)
	} else {
		args = append(args, "--since=@"+strconv.FormatInt(j.since, 10))
	}
	cmd := j.Command(ctx, args...)
	cmd.WaitDelay = 5 * time.Second
	var stderr tail
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	lines := make(chan []byte, 64)
	go func() {
		defer close(lines)
		for r := bufio.NewReaderSize(out, 64<<10); ; {
			line, err := r.ReadBytes('\n')
			if err != nil { // an unfinished line comes again after the restart
				return
			}
			select {
			case lines <- line:
			case <-ctx.Done():
				return
			}
		}
	}()
	err = j.deliver(ctx, lines)
	cancel()
	for range lines { // Wait closes the pipe, so reading must be over by then
	}
	if werr := cmd.Wait(); err == nil && werr != nil {
		err = errors.New(strings.TrimSpace(werr.Error() + " " + stderr.String()))
	}
	return err
}

// deliver groups lines into batches. While the server is away it stops reading, journalctl
// blocks on its full pipe, and the entries stay safe in the journal.
func (j *Journal) deliver(ctx context.Context, lines <-chan []byte) error {
	var batch bytes.Buffer
	var count int
	var cursor string
	var due <-chan time.Time
	flush := func() error {
		due = nil
		if cursor == "" {
			return nil
		}
		if batch.Len() > 0 {
			if err := j.send(ctx, batch.Bytes()); err != nil {
				return err
			}
		}
		j.offset += int64(batch.Len())
		j.cursor, cursor, count = cursor, "", 0
		batch.Reset()
		return j.remember()
	}
	for {
		select {
		case <-due:
			if err := flush(); err != nil {
				return err
			}
		case line, ok := <-lines:
			if !ok {
				return flush()
			}
			var e struct {
				Cursor string `json:"__CURSOR"`
			}
			if json.Unmarshal(line, &e) != nil || e.Cursor == "" {
				continue
			}
			if batch.Len()+len(line) > maxBatch || count == maxCount {
				if err := flush(); err != nil {
					return err
				}
			}
			cursor = e.Cursor
			if len(line) > maxBatch {
				slog.Warn("journal entry is too large and was skipped", "bytes", len(line))
				continue
			}
			batch.Write(line)
			count++
			if due == nil {
				due = time.After(j.Poll)
			}
		}
	}
}

// tail keeps the end of what a command says about its problems.
type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	t.b = t.b[max(0, len(t.b)-500):]
	return len(p), nil
}

func (t *tail) String() string { return string(t.b) }
