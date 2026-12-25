package api

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"

	"yamori/internal/auth"
	"yamori/internal/detect"
	"yamori/internal/store"
)

// setupState tells the browser whether the first administrator has to be created.
func (s *Server) setupState(w http.ResponseWriter, r *http.Request) error {
	has, err := s.store.HasUsers(r.Context())
	if err != nil {
		return err
	}
	return reply(w, http.StatusOK, map[string]bool{"needed": !has})
}

// setup creates the first administrator. The code from the server's own output proves that
// the visitor controls the machine; otherwise whoever finds a new server first would own it.
func (s *Server) setup(w http.ResponseWriter, r *http.Request) error {
	var in struct{ Code, Name, Password string }
	if err := body(w, r, &in); err != nil {
		return err
	}
	ip := s.clientIP(r)
	if !s.byIP.Allow(detect.Site(ip)) {
		w.Header().Set("Retry-After", "300")
		return fail(http.StatusTooManyRequests, "too many attempts, try again in a few minutes")
	}
	if has, err := s.store.HasUsers(r.Context()); err != nil {
		return err
	} else if has {
		return fail(http.StatusConflict, "setup is already done, sign in instead")
	}
	code := strings.ToUpper(strings.TrimSpace(in.Code))
	if s.cfg.SetupCode == "" || subtle.ConstantTimeCompare([]byte(code), []byte(s.cfg.SetupCode)) != 1 {
		return fail(http.StatusForbidden, "wrong setup code")
	}
	if !nameFormat.MatchString(in.Name) {
		return fail(http.StatusBadRequest, "name must be 1-64 letters, digits, dots, dashes or underscores")
	}
	if err := auth.CheckPolicy(in.Password); err != nil {
		return fail(http.StatusBadRequest, err.Error())
	}
	if err := s.store.AddFirstUser(r.Context(), in.Name, auth.HashPassword(in.Password)); errors.Is(err, store.ErrExists) {
		return fail(http.StatusConflict, "setup is already done, sign in instead")
	} else if err != nil {
		return err
	}
	if err := s.store.Audit(r.Context(), in.Name, "user.create", in.Name, "admin, first setup", ip); err != nil {
		return err
	}
	if s.cfg.OnSetup != nil {
		s.cfg.OnSetup()
	}
	return reply(w, http.StatusCreated, struct{}{})
}
