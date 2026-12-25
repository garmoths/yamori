package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"yamori/internal/auth"
	"yamori/internal/build"
	"yamori/internal/event"
	"yamori/internal/parse"
	"yamori/internal/pipeline"
	"yamori/internal/query"
	"yamori/internal/store"
)

func (s *Server) ingest(w http.ResponseWriter, r *http.Request) error {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return fail(http.StatusUnauthorized, "ingest token required")
	}
	agent, err := s.store.TokenName(r.Context(), auth.HashToken(tok))
	if errors.Is(err, store.ErrNotFound) {
		return fail(http.StatusUnauthorized, "ingest token required")
	} else if err != nil {
		return err
	}
	format := r.URL.Query().Get("format")
	if _, ok := parse.Lookup(format); !ok {
		return fail(http.StatusBadRequest, "format must be "+parse.Names)
	}
	var src io.Reader = http.MaxBytesReader(w, r.Body, maxIngest)
	if r.Header.Get("Content-Encoding") == "gzip" {
		gz, err := gzip.NewReader(src)
		if err != nil {
			return fail(http.StatusBadRequest, "invalid gzip data")
		}
		src = gz
	}
	// Limits the decompressed size as well, so a small gzip bomb cannot fill memory.
	data, err := io.ReadAll(io.LimitReader(src, maxIngest+1))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return err
		}
		return fail(http.StatusBadRequest, "could not read body")
	}
	if len(data) > maxIngest {
		return fail(http.StatusRequestEntityTooLarge, "batch exceeds 10 MiB")
	}
	// Counted before parsing: 10 MiB of tiny lines would otherwise become gigabytes of events.
	if bytes.Count(data, []byte{'\n'}) > maxLines {
		return fail(http.StatusRequestEntityTooLarge, "batch exceeds 50000 lines")
	}
	from, start, err := s.source(r, tok)
	if err != nil {
		return err
	}
	now := time.Now().In(zone(r))
	var evs []*event.Event
	unparsed := 0
	next := start
	for line := range bytes.Lines(data) {
		at := next
		next += int64(len(line))
		for i, text := range parse.Split(format, string(line)) {
			ev, err := parse.Line(format, text, now)
			if errors.Is(err, parse.ErrEmpty) {
				continue
			}
			if err != nil {
				unparsed++
				ev = parse.Raw(text, format, err, now)
			} else if strings.EqualFold(strings.TrimSpace(ev.Source.Product), "yamori") {
				ev.Source.Product = "external" // only the server itself may report as yamori
			}
			if ev.Host == "" { // web server and audit logs do not name their machine
				ev.Host = agent
			}
			ev.Fields["agent"] = agent // provenance is set by the server, never by the sender
			evs = append(evs, ev)
			from.Offsets = append(from.Offsets, at+int64(i))
		}
		if len(evs) > maxLines {
			return fail(http.StatusRequestEntityTooLarge, "batch exceeds 50000 lines")
		}
	}
	from.End = next
	s.touch(tok, now)
	stored, err := s.pipe.SubmitFrom(evs, from)
	switch {
	case errors.Is(err, pipeline.ErrFull):
		w.Header().Set("Retry-After", "1")
		return fail(http.StatusTooManyRequests, "ingest queue is full, retry the whole batch")
	case errors.Is(err, pipeline.ErrClosed):
		return fail(http.StatusServiceUnavailable, "shutting down")
	case err != nil:
		return err
	}
	// Acknowledge only what is on disk. The agent keeps a batch until it sees this answer, so
	// a crash at any point leads to a repeat and never to a gap.
	select {
	case err := <-stored:
		if err != nil {
			return fail(http.StatusServiceUnavailable, "events could not be stored, retry the whole batch")
		}
	case <-r.Context().Done():
		return r.Context().Err()
	}
	return reply(w, http.StatusAccepted, map[string]int{"accepted": len(evs), "unparsed": unparsed})
}

// touch notes when a sender was last active, at most every ten seconds per sender.
func (s *Server) touch(tok string, now time.Time) {
	hash := auth.HashToken(tok)
	if last, ok := s.active.Load(hash); ok && now.Sub(last.(time.Time)) < 10*time.Second {
		return
	}
	s.active.Store(hash, now)
	if err := s.store.TouchToken(context.Background(), hash, now); err != nil {
		slog.Error("sender activity not stored", "err", err)
	}
}

// zone is the time zone of the agent's machine. Many logs give the local time without naming it.
func zone(r *http.Request) *time.Location {
	t, err := time.Parse("-07:00", r.Header.Get("Yamori-Zone"))
	if err != nil {
		return time.Local
	}
	_, offset := t.Zone()
	return time.FixedZone("", offset)
}

var streamFormat = regexp.MustCompile(`^[0-9a-f]{32}$`)

// source reads the optional position headers. The stream is scoped to the token, so one
// agent cannot make the server skip another agent's events.
func (s *Server) source(r *http.Request, tok string) (pipeline.Source, int64, error) {
	stream := r.Header.Get("Yamori-Stream")
	if stream == "" {
		return pipeline.Source{}, 0, nil
	}
	start, err := strconv.ParseInt(r.Header.Get("Yamori-Offset"), 10, 64)
	if err != nil || start < 0 || start > 1<<60 || !streamFormat.MatchString(stream) {
		return pipeline.Source{}, 0, fail(http.StatusBadRequest, "invalid stream position")
	}
	return pipeline.Source{Stream: auth.HashToken(tok + "|" + stream)}, start, nil
}

// window reads from and to as RFC 3339, defaulting to the last 24 hours.
func window(r *http.Request) (from, to time.Time, err error) {
	q := r.URL.Query()
	to = time.Now().Add(parse.MaxSkew)
	from = time.Now().Add(-24 * time.Hour)
	if v := q.Get("to"); v != "" {
		if to, err = time.Parse(time.RFC3339, v); err != nil {
			return from, to, fail(http.StatusBadRequest, "to must be an RFC 3339 time")
		}
	}
	if v := q.Get("from"); v != "" {
		if from, err = time.Parse(time.RFC3339, v); err != nil {
			return from, to, fail(http.StatusBadRequest, "from must be an RFC 3339 time")
		}
	}
	if !from.Before(to) || from.Year() < 1970 || to.Year() > 9999 {
		return from, to, fail(http.StatusBadRequest, "from must be before to")
	}
	return from, to, nil
}

func limit(r *http.Request, def, max int) int {
	n, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || n < 1 {
		return def
	}
	return min(n, max)
}

func (s *Server) events(w http.ResponseWriter, r *http.Request, _ store.User) error {
	from, to, err := window(r)
	if err != nil {
		return err
	}
	f, err := query.Compile(r.URL.Query().Get("q"))
	if err != nil {
		return fail(http.StatusBadRequest, err.Error())
	}
	cursor := r.URL.Query().Get("cursor")
	if cursor != "" && !cursorFormat.MatchString(cursor) {
		return fail(http.StatusBadRequest, "invalid cursor")
	}
	ctx, cancel := context.WithTimeout(r.Context(), requestTime)
	defer cancel()
	evs, next, err := s.store.Events(ctx, store.Search{Filter: f, From: from, To: to, Cursor: cursor, Limit: limit(r, 50, 500)})
	if err != nil {
		return errors.Join(err, ctx.Err())
	}
	return send(w, r, map[string]any{"events": evs, "next": next})
}

var cursorFormat = regexp.MustCompile(`^-?\d{1,18}_\d{1,18}$`)

func (s *Server) stats(w http.ResponseWriter, r *http.Request, _ store.User) error {
	from, to, err := window(r)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), requestTime)
	defer cancel()
	st, err := s.store.Stats(ctx, from, to, 48)
	if err != nil {
		return errors.Join(err, ctx.Err())
	}
	p := &s.pipe.Stats
	return reply(w, http.StatusOK, map[string]any{"stats": st, "from": from, "to": to, "system": map[string]any{
		"accepted": p.Accepted.Load(), "rejected": p.Rejected.Load(), "stored": p.Stored.Load(), "failed": p.Failed.Load(),
		"queue": s.pipe.Depth(), "version": build.Number, "evicted": s.pipe.Detector().Evicted(), "uptime_seconds": int(time.Since(s.started).Seconds())}})
}

func (s *Server) mutes(w http.ResponseWriter, r *http.Request, _ store.User) error {
	ms, err := s.store.Mutes(r.Context())
	if err != nil {
		return err
	}
	return reply(w, http.StatusOK, map[string]any{"mutes": ms})
}

// addMute works from an alert, so the rule and value always exist.
func (s *Server) addMute(w http.ResponseWriter, r *http.Request, u store.User) error {
	var in struct {
		Alert, Field, Reason string
		Days                 int
	}
	if err := body(w, r, &in); err != nil {
		return err
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Reason == "" || len(in.Reason) > 500 || in.Days < 1 || in.Days > 90 {
		return fail(http.StatusBadRequest, "a reason and a duration of 1 to 90 days are required")
	}
	a, err := s.store.Alert(r.Context(), in.Alert)
	if err != nil {
		return err
	}
	value, ok := a.Entity[in.Field]
	if in.Field != "" && !ok {
		return fail(http.StatusBadRequest, "the alert has no such field")
	}
	if err := s.store.AddMute(r.Context(), store.Mute{RuleID: a.RuleID, RuleTitle: a.Title, Field: in.Field, Value: value,
		Reason: in.Reason, CreatedBy: u.Name, Expires: time.Now().AddDate(0, 0, in.Days)}); err != nil {
		return err
	}
	detail := strconv.Itoa(in.Days) + "d: " + in.Reason
	if in.Field != "" {
		detail = in.Field + "=" + value + ", " + detail
	}
	if err := s.store.Audit(r.Context(), u.Name, "mute.create", a.Title, detail, s.clientIP(r)); err != nil {
		return err
	}
	return reply(w, http.StatusCreated, struct{}{})
}

func (s *Server) deleteMute(w http.ResponseWriter, r *http.Request, u store.User) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	name, err := s.store.NameOf(r.Context(), "mute", id)
	if err != nil {
		return err
	}
	if err := s.store.DeleteMute(r.Context(), id); err != nil {
		return err
	}
	if err := s.store.Audit(r.Context(), u.Name, "mute.delete", name, "", s.clientIP(r)); err != nil {
		return err
	}
	return reply(w, http.StatusOK, struct{}{})
}

func (s *Server) audit(w http.ResponseWriter, r *http.Request, _ store.User) error {
	log, err := s.store.AuditLog(r.Context(), limit(r, 200, 1000))
	if err != nil {
		return err
	}
	n, head, err := s.store.VerifyAudit(r.Context())
	res := map[string]any{"entries": log, "verified": n, "head": head, "intact": err == nil}
	if err != nil {
		slog.Error("audit verification failed", "err", err)
		res["problem"] = err.Error()
	}
	return reply(w, http.StatusOK, res)
}

func (s *Server) tokens(w http.ResponseWriter, r *http.Request, _ store.User) error {
	ts, err := s.store.Tokens(r.Context())
	if err != nil {
		return err
	}
	return reply(w, http.StatusOK, map[string]any{"tokens": ts, "version": build.Number})
}

func (s *Server) addToken(w http.ResponseWriter, r *http.Request, u store.User) error {
	var in struct{ Name string }
	if err := body(w, r, &in); err != nil {
		return err
	}
	if !nameFormat.MatchString(in.Name) {
		return fail(http.StatusBadRequest, "name must be 1-64 letters, digits, dots, dashes or underscores")
	}
	tok := auth.NewToken("ymr_")
	if err := errors.Join(s.store.AddToken(r.Context(), in.Name, auth.HashToken(tok)),
		s.store.Audit(r.Context(), u.Name, "token.create", in.Name, "", s.clientIP(r))); err != nil {
		return err
	}
	return reply(w, http.StatusCreated, map[string]string{"token": tok})
}

func pathID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return 0, store.ErrNotFound
	}
	return id, nil
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request, u store.User) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	name, err := s.store.NameOf(r.Context(), "token", id)
	if err != nil {
		return err
	}
	if err := s.store.RevokeToken(r.Context(), id); err != nil {
		return err
	}
	if err := s.store.Audit(r.Context(), u.Name, "token.revoke", name, "", s.clientIP(r)); err != nil {
		return err
	}
	return reply(w, http.StatusOK, struct{}{})
}

func (s *Server) users(w http.ResponseWriter, r *http.Request, _ store.User) error {
	us, err := s.store.Users(r.Context())
	if err != nil {
		return err
	}
	return reply(w, http.StatusOK, map[string]any{"users": us})
}

var nameFormat = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func (s *Server) addUser(w http.ResponseWriter, r *http.Request, u store.User) error {
	var in struct{ Name, Password, Role string }
	if err := body(w, r, &in); err != nil {
		return err
	}
	if !nameFormat.MatchString(in.Name) || auth.ParseRole(in.Role) == 0 {
		return fail(http.StatusBadRequest, "invalid name or role")
	}
	if err := auth.CheckPolicy(in.Password); err != nil {
		return fail(http.StatusBadRequest, err.Error())
	}
	if err := s.store.AddUser(r.Context(), in.Name, auth.HashPassword(in.Password), in.Role); err != nil {
		return err
	}
	if err := s.store.Audit(r.Context(), u.Name, "user.create", in.Name, in.Role, s.clientIP(r)); err != nil {
		return err
	}
	return reply(w, http.StatusCreated, struct{}{})
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request, u store.User) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var in struct {
		Role, Password string
		Disabled       bool
	}
	if err := body(w, r, &in); err != nil {
		return err
	}
	if auth.ParseRole(in.Role) == 0 {
		return fail(http.StatusBadRequest, "invalid role")
	}
	hash, detail := "", in.Role
	if in.Password != "" {
		if err := auth.CheckPolicy(in.Password); err != nil {
			return fail(http.StatusBadRequest, err.Error())
		}
		hash, detail = auth.HashPassword(in.Password), detail+", password reset"
	}
	if in.Disabled {
		detail += ", disabled"
	}
	name, err := s.store.NameOf(r.Context(), "user", id)
	if err != nil {
		return err
	}
	if err := s.store.UpdateUser(r.Context(), id, in.Role, in.Disabled, hash); err != nil {
		return err
	}
	if err := s.store.Audit(r.Context(), u.Name, "user.update", name, detail, s.clientIP(r)); err != nil {
		return err
	}
	return reply(w, http.StatusOK, struct{}{})
}
