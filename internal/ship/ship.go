// Package ship follows log files or the systemd journal and delivers them to a Yamori server
// or, without one, to a function.
package ship

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	maxBatch = 1 << 20 // bytes of raw log per request
	maxCount = 5000    // lines per request
	minBatch = 4 << 10 // smaller pieces are not tried when a proxy calls a batch too large
	maxDelay = 30 * time.Second
)

// Shipper follows one file. The saved position only moves after the server has accepted a
// batch, so a crash or outage repeats lines instead of losing them. Every request names the
// file and the byte offset, which lets the server recognize and skip the repeats.
type Shipper struct {
	Path, StateFile string // without a StateFile nothing is remembered
	URL, Token      string // URL includes the format parameter
	Client          *http.Client
	Poll            time.Duration

	Sink  func([]byte) // receives the batches instead of a server
	Idle  func()       // called when everything that exists has been delivered
	Start int64        // where to begin in the first file

	file   *os.File
	offset int64
	stream string // random name for the current file contents
	seen   string // first bytes of the current file, as far as they were read
	next   string // a rotated file that comes before the one at Path
	limit  int    // largest request that a proxy lets through, 0 if unknown
}

type state struct {
	Stream string `json:"stream"`
	Offset int64  `json:"offset"`
	Head   string `json:"head,omitempty"`   // first bytes of the file, to recognize it after a restart
	Cursor string `json:"cursor,omitempty"` // journal only
	Since  int64  `json:"since,omitempty"`  // journal only
}

const headLen = 128

func head(f *os.File, upTo int64) string {
	b := make([]byte, min(headLen, upTo))
	n, _ := f.ReadAt(b, 0)
	return string(b[:n])
}

// Run blocks until ctx ends or the server rejects the credentials.
func (s *Shipper) Run(ctx context.Context) error {
	defer func() {
		if s.file != nil {
			s.file.Close()
		}
	}()
	for {
		progress, err := s.step(ctx)
		if err != nil {
			return err
		}
		if progress {
			if ctx.Err() != nil {
				return nil
			}
			continue
		}
		if s.Idle != nil {
			s.Idle()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(s.Poll):
		}
	}
}

func (s *Shipper) step(ctx context.Context) (bool, error) {
	if s.file == nil {
		path := cmp.Or(s.next, s.Path)
		f, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			s.next = ""
			return false, nil // between rotation and recreation
		}
		if err != nil {
			return false, err
		}
		s.file = f
		if s.next != "" || !s.restore() {
			if err := s.begin(); err != nil {
				return false, err
			}
			s.offset, s.Start = s.Start, 0
		}
		s.next = ""
	}
	info, err := s.file.Stat()
	if err != nil {
		return false, err
	}
	if info.Size() < s.offset || head(s.file, int64(len(s.seen))) != s.seen { // truncated in place (copytruncate)
		if f := s.rotated(s.offset, s.seen); f != nil { // the copy has what was written since the last look
			s.file.Close()
			s.file = f
			return true, nil
		}
		if err := s.begin(); err != nil {
			return false, err
		}
	}
	batch, err := s.read()
	if err != nil {
		return false, err
	}
	if len(batch) > 0 {
		// Saved before the first batch is sent. If its answer gets lost and the log is rotated,
		// the new file must not be taken for the one that the server already knows.
		if h := head(s.file, headLen); len(s.seen) < headLen && len(h) > len(s.seen) && strings.HasPrefix(h, s.seen) {
			s.seen = h
			if err := s.save(); err != nil {
				return false, err
			}
		}
		if err := s.send(ctx, batch); err != nil {
			if ctx.Err() != nil {
				return false, nil
			}
			return false, err
		}
		s.offset += int64(len(batch))
		return true, s.save()
	}
	// Everything complete has been sent. Move on if the path now names another file.
	if now, err := os.Stat(s.Path); err == nil && !os.SameFile(info, now) {
		if s.offset < info.Size() { // final line without a newline
			rest := make([]byte, min(info.Size()-s.offset, maxBatch))
			if n, _ := s.file.ReadAt(rest, s.offset); n > 0 {
				if err := s.send(ctx, rest[:n]); err != nil {
					return false, err
				}
			}
		}
		s.file.Close()
		s.file, s.offset, s.next = nil, 0, s.newer(info)
		if s.StateFile == "" {
			return true, nil
		}
		return true, os.Remove(s.StateFile)
	}
	return false, nil
}

// read returns whole lines from the current position, or an oversized fragment.
func (s *Shipper) read() ([]byte, error) {
	r := bufio.NewReader(io.NewSectionReader(s.file, s.offset, maxBatch))
	var out []byte
	for range maxCount {
		line, err := r.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			if len(out) == 0 && len(line) == maxBatch {
				return line, nil // one line larger than a batch: pass it on in pieces
			}
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		out = append(out, line...)
	}
	return out, nil
}

var (
	errRejected = errors.New("server rejected the token")
	errTooLarge = errors.New("the server or a proxy in front of it says the request is too large")
)

// send delivers a batch that starts at the current position, in smaller parts if necessary.
func (s *Shipper) send(ctx context.Context, batch []byte) error {
	if s.Sink != nil {
		s.Sink(batch)
		return nil
	}
	return s.sendAt(ctx, batch, s.offset)
}

func (s *Shipper) sendAt(ctx context.Context, batch []byte, at int64) error {
	if s.limit == 0 || len(batch) <= s.limit {
		if err := s.deliver(ctx, batch, at); !errors.Is(err, errTooLarge) {
			return err
		}
		if len(batch) <= minBatch {
			slog.Error("skipped, because even a small request is refused as too large", "file", s.Path, "bytes", len(batch), "position", at)
			return nil
		}
		s.limit = max(len(batch)/2, minBatch)
	}
	cut := bytes.LastIndexByte(batch[:s.limit], '\n') + 1
	if cut == 0 {
		cut = s.limit
	}
	if err := s.sendAt(ctx, batch[:cut], at); err != nil || cut == len(batch) {
		return err
	}
	return s.sendAt(ctx, batch[cut:], at+int64(cut))
}

// deliver retries until the batch is accepted.
func (s *Shipper) deliver(ctx context.Context, batch []byte, at int64) error {
	var body bytes.Buffer
	gz := gzip.NewWriter(&body)
	gz.Write(batch)
	gz.Close()
	for delay := 250 * time.Millisecond; ; delay = min(delay*2, maxDelay) {
		wait, err := s.post(ctx, body.Bytes(), at)
		if err == nil || errors.Is(err, errRejected) || errors.Is(err, errTooLarge) || ctx.Err() != nil {
			return err
		}
		slog.Warn("delivery failed, will retry", "file", s.Path, "err", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(max(wait, delay)):
		}
	}
}

func (s *Shipper) post(ctx context.Context, body []byte, at int64) (time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", s.URL, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+s.Token)
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("Yamori-Zone", time.Now().Format("-07:00")) // for lines that give the local time only
	req.Header.Set("Yamori-Stream", s.stream)
	req.Header.Set("Yamori-Offset", strconv.FormatInt(at, 10))
	res, err := s.Client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	switch res.StatusCode {
	case http.StatusAccepted:
		return 0, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return 0, errRejected
	case http.StatusRequestEntityTooLarge:
		return 0, errTooLarge
	}
	secs, _ := strconv.Atoi(res.Header.Get("Retry-After"))
	return min(time.Duration(secs)*time.Second, maxDelay), fmt.Errorf("server answered %s", res.Status)
}

// begin starts a new stream. It is saved before anything is sent, so that a crash during
// the first batch does not make its repeat look like a different file.
func (s *Shipper) begin() error {
	s.stream, s.offset, s.seen = newStream(), 0, head(s.file, headLen)
	return s.save()
}

func newStream() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// restore resumes only if the file still starts the way it did, since inode numbers are reused.
// If it was rotated in the meantime, the rest of the old file comes first.
func (s *Shipper) restore() bool {
	st, ok := load(s.StateFile)
	if !ok {
		return false
	}
	if !continues(s.file, st.Offset, st.Head) {
		f := s.rotated(st.Offset, st.Head)
		if f == nil {
			slog.Warn("the log was replaced while the agent was stopped and the old file was not found, lines may be missing", "file", s.Path)
			return false
		}
		s.file.Close()
		s.file = f
	}
	s.stream, s.offset, s.seen = st.Stream, st.Offset, st.Head
	return true
}

func continues(f *os.File, offset int64, seen string) bool {
	info, err := f.Stat()
	return err == nil && info.Mode().IsRegular() && info.Size() >= offset && head(f, int64(len(seen))) == seen
}

// copies lists what logrotate makes of a log, such as auth.log.1 and auth.log-20261225. Compressed
// ones are left out.
var rotatedName = regexp.MustCompile(`^[.-]\d[\d.-]*$`)

func (s *Shipper) copies() []string {
	var out []string
	entries, _ := os.ReadDir(filepath.Dir(s.Path))
	for _, e := range entries {
		if rest, ok := strings.CutPrefix(e.Name(), filepath.Base(s.Path)); ok && rotatedName.MatchString(rest) {
			out = append(out, filepath.Join(filepath.Dir(s.Path), e.Name()))
		}
	}
	return out
}

// rotated finds the file that was read up to offset under its new name.
func (s *Shipper) rotated(offset int64, seen string) *os.File {
	if seen == "" {
		return nil // nothing to recognize it by
	}
	for _, p := range s.copies() {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		if continues(f, offset, seen) {
			return f
		}
		f.Close()
	}
	return nil
}

// newer returns the oldest rotated file that was written after the given one, or "" if the
// file at Path is next. There is one if the log was rotated more than once.
func (s *Shipper) newer(than os.FileInfo) (path string) {
	current, _ := os.Stat(s.Path)
	var oldest time.Time
	for _, p := range s.copies() {
		info, err := os.Stat(p)
		if err != nil || !info.Mode().IsRegular() || os.SameFile(info, than) || os.SameFile(info, current) || !info.ModTime().After(than.ModTime()) {
			continue
		}
		if path == "" || info.ModTime().Before(oldest) {
			path, oldest = p, info.ModTime()
		}
	}
	return path
}

func (s *Shipper) save() error {
	return store(s.StateFile, state{Stream: s.stream, Offset: s.offset, Head: s.seen})
}

func load(path string) (st state, ok bool) {
	if path == "" {
		return st, false
	}
	b, err := os.ReadFile(path)
	return st, err == nil && json.Unmarshal(b, &st) == nil && st.Offset >= 0 && st.Stream != ""
}

func store(path string, st state) error {
	if path == "" {
		return nil
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path) // atomic, so a crash cannot leave half a file
}
