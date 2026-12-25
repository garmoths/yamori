// Package ship follows log files or the systemd journal and delivers them to a Yamori server
// or, without one, to a function.
package ship

import (
	"bufio"
	"bytes"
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
	"strconv"
	"time"
)

const (
	maxBatch = 1 << 20 // bytes of raw log per request
	maxCount = 5000    // lines per request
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
		f, err := os.Open(s.Path)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil // between rotation and recreation
		}
		if err != nil {
			return false, err
		}
		s.file = f
		if !s.restore() {
			if err := s.begin(); err != nil {
				return false, err
			}
			s.offset, s.Start = s.Start, 0
		}
	}
	info, err := s.file.Stat()
	if err != nil {
		return false, err
	}
	if info.Size() < s.offset { // truncated in place (copytruncate)
		if err := s.begin(); err != nil {
			return false, err
		}
	}
	batch, err := s.read()
	if err != nil {
		return false, err
	}
	if len(batch) > 0 {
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
		s.file, s.offset = nil, 0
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

var errRejected = errors.New("server rejected the token")

// send retries until the batch is accepted.
func (s *Shipper) send(ctx context.Context, batch []byte) error {
	if s.Sink != nil {
		s.Sink(batch)
		return nil
	}
	var body bytes.Buffer
	gz := gzip.NewWriter(&body)
	gz.Write(batch)
	gz.Close()
	for delay := 250 * time.Millisecond; ; delay = min(delay*2, maxDelay) {
		wait, err := s.post(ctx, body.Bytes())
		if err == nil || errors.Is(err, errRejected) || ctx.Err() != nil {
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

func (s *Shipper) post(ctx context.Context, body []byte) (time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", s.URL, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+s.Token)
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("Yamori-Stream", s.stream)
	req.Header.Set("Yamori-Offset", strconv.FormatInt(s.offset, 10))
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
	}
	secs, _ := strconv.Atoi(res.Header.Get("Retry-After"))
	return min(time.Duration(secs)*time.Second, maxDelay), fmt.Errorf("server answered %s", res.Status)
}

// begin starts a new stream. It is saved before anything is sent, so that a crash during
// the first batch does not make its repeat look like a different file.
func (s *Shipper) begin() error {
	s.stream, s.offset = newStream(), 0
	return s.save()
}

func newStream() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// restore resumes only if the file still starts the way it did, since inode numbers are reused.
func (s *Shipper) restore() bool {
	st, ok := load(s.StateFile)
	if !ok {
		return false
	}
	if info, err := s.file.Stat(); err != nil || info.Size() < st.Offset || head(s.file, st.Offset) != st.Head {
		return false
	}
	s.stream, s.offset = st.Stream, st.Offset
	return true
}

func (s *Shipper) save() error {
	return store(s.StateFile, state{Stream: s.stream, Offset: s.offset, Head: head(s.file, s.offset)})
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
