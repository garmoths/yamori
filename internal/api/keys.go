package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"yamori/internal/auth"
	"yamori/internal/store"
)

// noKeys marks routes that need a signed-in person. A leaked key must not be able to create
// further keys, change a password or reach what only administrators see.
const noKeys auth.Role = -1

const maxKeys = 200

func roleOf(u store.User) auth.Role {
	if u.Role == "status" {
		return auth.Status
	}
	return auth.ParseRole(u.Role)
}

// keyUser resolves "Authorization: Bearer ymk_...". The rights are the lesser of what the key
// and its owner have now.
func (s *Server) keyUser(r *http.Request, header string) (store.User, error) {
	key, ok := strings.CutPrefix(header, "Bearer ")
	if !ok {
		return store.User{}, fail(http.StatusUnauthorized, "sign in required")
	}
	hash := auth.HashToken(strings.TrimSpace(key))
	u, role, err := s.store.KeyUser(r.Context(), hash)
	if errors.Is(err, store.ErrNotFound) {
		return u, fail(http.StatusUnauthorized, "this key is not valid (any more)")
	} else if err != nil {
		return u, err
	}
	if roleOf(store.User{Role: role}) < roleOf(u) {
		u.Role = role
	}
	now := time.Now()
	if last, ok := s.active.Load(hash); !ok || now.Sub(last.(time.Time)) > time.Minute {
		s.active.Store(hash, now)
		if err := s.store.TouchKey(context.WithoutCancel(r.Context()), hash, now); err != nil {
			slog.Error("key use not stored", "err", err)
		}
	}
	return u, nil
}

// owner limits people to their own keys. Administrators see everyone's.
func owner(u store.User) int64 {
	if u.Role == "admin" {
		return 0
	}
	return u.ID
}

func (s *Server) keys(w http.ResponseWriter, r *http.Request, u store.User) error {
	ks, err := s.store.Keys(r.Context(), owner(u))
	if err != nil {
		return err
	}
	return reply(w, http.StatusOK, map[string]any{"keys": ks, "pin": s.cfg.Pin})
}

func (s *Server) addKey(w http.ResponseWriter, r *http.Request, u store.User) error {
	var in struct {
		Name, Role string
		Days       int // 0 for no end
	}
	if err := body(w, r, &in); err != nil {
		return err
	}
	if !nameFormat.MatchString(in.Name) {
		return fail(http.StatusBadRequest, "name must be 1-64 letters, digits, dots, dashes or underscores")
	}
	switch role := roleOf(store.User{Role: in.Role}); {
	case role == 0 || role > auth.Analyst:
		return fail(http.StatusBadRequest, "role must be status, viewer or analyst")
	case role > roleOf(u):
		return fail(http.StatusForbidden, "a key cannot have more rights than you")
	case in.Days < 0 || in.Days > 3650:
		return fail(http.StatusBadRequest, "days must be between 0 and 3650")
	}
	if ks, err := s.store.Keys(r.Context(), u.ID); err != nil {
		return err
	} else if len(ks) >= maxKeys {
		return fail(http.StatusConflict, "delete keys that are no longer used first")
	}
	var until time.Time
	if in.Days > 0 {
		until = time.Now().AddDate(0, 0, in.Days)
	}
	key := auth.NewToken("ymk_")
	if err := errors.Join(s.store.AddKey(r.Context(), in.Name, auth.HashToken(key), u.ID, in.Role, until),
		s.store.Audit(r.Context(), u.Name, "key.create", in.Name, in.Role, s.clientIP(r))); err != nil {
		return err
	}
	return reply(w, http.StatusCreated, map[string]string{"key": key})
}

func (s *Server) deleteKey(w http.ResponseWriter, r *http.Request, u store.User) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	name, err := s.store.DeleteKey(r.Context(), id, owner(u))
	if err != nil {
		return err
	}
	if err := s.store.Audit(r.Context(), u.Name, "key.delete", name, "", s.clientIP(r)); err != nil {
		return err
	}
	return reply(w, http.StatusOK, struct{}{})
}

// dropKey lets a program give back its own key.
func (s *Server) dropKey(w http.ResponseWriter, r *http.Request, u store.User) error {
	if u.Key == "" {
		return fail(http.StatusBadRequest, "no key was used")
	}
	key, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if err := errors.Join(s.store.DeleteKeyByHash(r.Context(), auth.HashToken(strings.TrimSpace(key))),
		s.store.Audit(r.Context(), u.Name, "key.delete", u.Key, "", s.clientIP(r))); err != nil {
		return err
	}
	return reply(w, http.StatusOK, struct{}{})
}

// status is a summary for the panels of other systems. It holds no log lines, addresses or
// account names, because panels are often seen by more people than Yamori itself.
func (s *Server) status(w http.ResponseWriter, r *http.Request, _ store.User) error {
	counts, err := s.store.OpenAlerts(r.Context())
	if err != nil {
		return err
	}
	ts, err := s.store.Tokens(r.Context())
	if err != nil {
		return err
	}
	events, err := s.store.CountEvents(r.Context(), time.Now().Add(-24*time.Hour))
	if err != nil {
		return err
	}
	type item struct {
		ID    string    `json:"id"`
		Title string    `json:"title"`
		Level string    `json:"level"`
		Time  time.Time `json:"time"`
		Count int       `json:"count"`
	}
	open, urgent := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}, []item{}
	for l := range open {
		open[l] = counts[l]
	}
	for _, l := range []string{"critical", "high"} {
		as, err := s.store.Alerts(r.Context(), store.AlertQuery{Status: "active", Level: l, Limit: 5 - len(urgent)})
		if err != nil {
			return err
		}
		for _, a := range as {
			urgent = append(urgent, item{a.ID, a.Title, a.Level, a.LastSeen, a.Count})
		}
	}
	sending, silent := 0, 0
	for _, t := range ts {
		switch {
		case t.Revoked:
		case t.Silent:
			silent++
		case t.Heartbeat != nil || t.LastEvent != nil:
			sending++
		}
	}
	state := "ok"
	switch {
	case open["critical"] > 0:
		state = "critical"
	case open["high"] > 0 || silent > 0:
		state = "warning"
	}
	return reply(w, http.StatusOK, map[string]any{"state": state, "open": open, "urgent": urgent, "events_24h": events,
		"sources": map[string]int{"sending": sending, "silent": silent}})
}

var originFormat = regexp.MustCompile(`^https?://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:\d{1,5})?$`)

// origins checks the addresses of panels. They become part of a security header.
func origins(list string) (string, error) {
	sites := strings.FieldsFunc(list, func(r rune) bool { return r == ' ' || r == ',' || r == '\n' || r == '\r' })
	if len(sites) > 20 {
		return "", fail(http.StatusBadRequest, "at most 20 addresses are allowed")
	}
	for i, o := range sites {
		if sites[i] = strings.TrimSuffix(o, "/"); len(o) > 200 || !originFormat.MatchString(sites[i]) {
			return "", fail(http.StatusBadRequest, "write addresses like https://panel.example.com, without a path")
		}
	}
	return strings.Join(sites, " "), nil
}

// mayFrame allows only the widget, and only on sites an administrator has named.
func (s *Server) mayFrame(r *http.Request) string {
	if r.URL.Path != "/widget.html" {
		return "'none'"
	}
	if p := s.frames.Load(); p != nil && *p != "" {
		return "'self' " + *p
	}
	return "'self'"
}

func plural(n int, s string) string {
	if n == 1 {
		return "1 " + s
	}
	return strconv.Itoa(n) + " " + s + "s"
}
