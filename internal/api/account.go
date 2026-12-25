package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"rsc.io/qr"

	"yamori/internal/auth"
	"yamori/internal/store"
)

// confirm asks for the password again before a login setting changes, so that an open
// browser or a stolen session is not enough. 403 is used because 401 means "signed out".
func (s *Server) confirm(r *http.Request, u store.User, pw string) error {
	key := "confirm|" + strconv.FormatInt(u.ID, 10)
	if !s.byUser.Allow(key) {
		return fail(http.StatusTooManyRequests, "too many attempts, try again in a few minutes")
	}
	if len(pw) > 256 || !auth.VerifyPassword(pw, u.Password) {
		s.observeLogin(u.Name, s.clientIP(r), "failure")
		return fail(http.StatusForbidden, "wrong password")
	}
	s.byUser.Reset(key)
	return nil
}

func (s *Server) sessionHash(r *http.Request) string {
	c, _ := r.Cookie(s.cookieName()) // present: the route has checked the session
	return auth.HashToken(c.Value)
}

// newMFA proposes a secret. Nothing is stored until enableMFA proves that the app has it.
func (s *Server) newMFA(w http.ResponseWriter, _ *http.Request, u store.User) error {
	secret := auth.NewTOTPSecret()
	code, err := qr.Encode(auth.TOTPURL(u.Name, secret), qr.M)
	if err != nil {
		return err
	}
	rows := make([]string, code.Size)
	for y := range rows {
		var b strings.Builder
		for x := range code.Size {
			if code.Black(x, y) {
				b.WriteByte('1')
			} else {
				b.WriteByte('0')
			}
		}
		rows[y] = b.String()
	}
	return reply(w, http.StatusOK, map[string]any{"secret": secret, "qr": rows})
}

func (s *Server) enableMFA(w http.ResponseWriter, r *http.Request, u store.User) error {
	var in struct{ Password, Secret, Code string }
	if err := body(w, r, &in); err != nil {
		return err
	}
	if u.MFA {
		return fail(http.StatusConflict, "two-step login is already on")
	}
	if !auth.ValidTOTPSecret(in.Secret) {
		return fail(http.StatusBadRequest, "invalid secret")
	}
	if err := s.confirm(r, u, in.Password); err != nil {
		return err
	}
	step, ok := auth.CheckTOTP(in.Secret, in.Code, time.Now())
	if !ok {
		return fail(http.StatusBadRequest, "wrong code, check the clock of your phone")
	}
	if err := errors.Join(s.store.SetMFA(r.Context(), u.ID, in.Secret, step, s.sessionHash(r)),
		s.store.Audit(r.Context(), u.Name, "mfa.enable", "", "", s.clientIP(r))); err != nil {
		return err
	}
	return reply(w, http.StatusOK, struct{}{})
}

func (s *Server) disableMFA(w http.ResponseWriter, r *http.Request, u store.User) error {
	var in struct{ Password, Code string }
	if err := body(w, r, &in); err != nil {
		return err
	}
	if !u.MFA {
		return fail(http.StatusConflict, "two-step login is off")
	}
	if s.requireMFA.Load() {
		return fail(http.StatusConflict, "two-step login is required here")
	}
	if err := s.confirm(r, u, in.Password); err != nil {
		return err
	}
	if ok, err := s.checkCode(r, u, in.Code); err != nil {
		return err
	} else if !ok {
		return fail(http.StatusForbidden, "wrong code")
	}
	if err := errors.Join(s.store.ClearMFA(r.Context(), u.ID), s.store.Audit(r.Context(), u.Name, "mfa.disable", "", "", s.clientIP(r))); err != nil {
		return err
	}
	return reply(w, http.StatusOK, struct{}{})
}

// checkCode is only reached with the right password, so its limit can be keyed by account
// alone: nobody else can use it to lock the user out, and changing address does not help.
func (s *Server) checkCode(r *http.Request, u store.User, code string) (bool, error) {
	if !s.byCode.Allow(strconv.FormatInt(u.ID, 10)) {
		return false, fail(http.StatusTooManyRequests, "too many attempts, try again in a few minutes")
	}
	secret, err := s.store.MFASecret(u)
	if err != nil {
		return false, err
	}
	step, ok := auth.CheckTOTP(secret, code, time.Now())
	if !ok {
		return false, nil
	}
	return s.store.UseMFAStep(r.Context(), u.ID, step)
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request, u store.User) error {
	var in struct{ Password, New string }
	if err := body(w, r, &in); err != nil {
		return err
	}
	if err := auth.CheckPolicy(in.New); err != nil {
		return fail(http.StatusBadRequest, err.Error())
	}
	if err := s.confirm(r, u, in.Password); err != nil {
		return err
	}
	if err := errors.Join(s.store.SetPassword(r.Context(), u.ID, auth.HashPassword(in.New), s.sessionHash(r)),
		s.store.Audit(r.Context(), u.Name, "password.change", "", "", s.clientIP(r))); err != nil {
		return err
	}
	return reply(w, http.StatusOK, struct{}{})
}

// resetMFA lets an admin help someone who lost the phone. Admins use the command line.
func (s *Server) resetMFA(w http.ResponseWriter, r *http.Request, u store.User) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	if id == u.ID {
		return fail(http.StatusForbidden, "use your account page for your own login")
	}
	name, err := s.store.NameOf(r.Context(), "user", id)
	if err != nil {
		return err
	}
	if err := s.store.ClearMFA(r.Context(), id); err != nil {
		return err
	}
	if err := s.store.Audit(r.Context(), u.Name, "mfa.reset", name, "", s.clientIP(r)); err != nil {
		return err
	}
	return reply(w, http.StatusOK, struct{}{})
}
