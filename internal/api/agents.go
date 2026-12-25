package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"yamori/internal/auth"
	"yamori/internal/build"
	"yamori/internal/event"
	"yamori/internal/receive"
	"yamori/internal/store"
)

var versionFormat = regexp.MustCompile(`^\d{1,5}\.\d{1,5}\.\d{1,5}$`)

func (s *Server) heartbeat(w http.ResponseWriter, r *http.Request) error {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return fail(http.StatusUnauthorized, "ingest token required")
	}
	now := time.Now()
	version := r.Header.Get("Yamori-Version")
	if !versionFormat.MatchString(version) {
		version = ""
	}
	name, returned, err := s.store.Heartbeat(r.Context(), auth.HashToken(tok), version, now)
	if errors.Is(err, store.ErrNotFound) {
		return fail(http.StatusUnauthorized, "ingest token required")
	} else if err != nil {
		return err
	}
	if returned {
		s.pipe.Submit([]*event.Event{agentEvent(name, "returned", name+" sends signs of life again", now)})
	}
	w.Header().Set("Yamori-Version", build.Number)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func agentEvent(name, outcome, msg string, now time.Time) *event.Event {
	return &event.Event{ID: event.NewID(), Time: now.UTC(), Received: now.UTC(), Host: name, Message: msg,
		Source: event.LogSource{Product: "yamori", Service: "agent"},
		Fields: map[string]any{"agent": name, "host": name, "outcome": outcome}}
}

// WatchAgents reports agents whose heartbeat has stopped for longer than limit. Senders that
// never gave a heartbeat, such as scripts, are not watched. While the server itself was down
// it could not receive any, so the count starts again when it starts.
func (s *Server) WatchAgents(ctx context.Context, every, limit time.Duration) {
	started := time.Now()
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if err := s.reportSilent(ctx, started, limit); err != nil && ctx.Err() == nil {
			slog.Error("agents not checked", "err", err)
		}
	}
}

func (s *Server) reportSilent(ctx context.Context, started time.Time, limit time.Duration) error {
	ts, err := s.store.Tokens(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	for _, t := range ts {
		if t.Revoked || t.Silent || t.Heartbeat == nil || now.Sub(*t.Heartbeat) < limit || now.Sub(started) < limit {
			continue
		}
		stored, err := s.pipe.Submit([]*event.Event{agentEvent(t.Name, "silent", "no sign of life from "+t.Name+" since "+t.Heartbeat.Format(time.RFC3339), now)})
		if err != nil {
			return err // tried again at the next tick
		}
		select {
		case err := <-stored:
			if err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
		if err := s.store.MarkSilent(ctx, t.ID, *t.Heartbeat); err != nil {
			return err
		}
	}
	return nil
}

// UseSyslog shows the receiver's devices in the interface. It must be called before serving.
func (s *Server) UseSyslog(r *receive.Receiver) { s.syslog = r }

func (s *Server) syslogStatus(w http.ResponseWriter, _ *http.Request, _ store.User) error {
	out := map[string]any{"addresses": []string{}, "senders": []receive.Sender{}, "lost": 0}
	if s.syslog != nil {
		out = map[string]any{"addresses": s.syslog.Addrs(), "senders": s.syslog.Senders(), "lost": s.syslog.Lost()}
	}
	return reply(w, http.StatusOK, out)
}
