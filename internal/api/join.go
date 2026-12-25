package api

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"yamori/deploy"
	"yamori/internal/auth"
	"yamori/internal/store"
)

const (
	inviteTime = time.Hour
	maxUses    = 100
)

// addInvite creates a code with which machines connect themselves. Unlike a token it is short
// lived, so it does no harm in a shell history.
func (s *Server) addInvite(w http.ResponseWriter, r *http.Request, u store.User) error {
	var in struct{ Machines int }
	if err := body(w, r, &in); err != nil {
		return err
	}
	if in.Machines < 1 || in.Machines > maxUses {
		return fail(http.StatusBadRequest, "one code can connect 1 to 100 machines")
	}
	code, until := auth.SetupCode(), time.Now().Add(inviteTime)
	if err := errors.Join(s.store.AddInvite(r.Context(), auth.HashToken(code), until, in.Machines),
		s.store.Audit(r.Context(), u.Name, "invite.create", plural(in.Machines, "machine"), "", s.clientIP(r))); err != nil {
		return err
	}
	return reply(w, http.StatusCreated, map[string]any{"code": code, "expires": until.UTC(), "pin": s.cfg.Pin})
}

// guess slows down whoever tries codes.
func (s *Server) guess(w http.ResponseWriter, r *http.Request, code string, use func(hash string) error) error {
	key := "join|" + s.clientIP(r)
	if !s.byCode.Allow(key) {
		w.Header().Set("Retry-After", "300")
		return fail(http.StatusTooManyRequests, "too many attempts, try again in a few minutes")
	}
	err := use(auth.HashToken(strings.ToUpper(strings.TrimSpace(code))))
	if errors.Is(err, store.ErrNotFound) {
		return fail(http.StatusForbidden, "this code is wrong, used up or older than an hour")
	} else if err == nil {
		s.byCode.Reset(key)
	}
	return err
}

// join gives a machine its own token in exchange for a code.
func (s *Server) join(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Code, Name string
		Replaces   string // the token this machine had before, which proves that it is the same one
	}
	if err := body(w, r, &in); err != nil {
		return err
	}
	if !nameFormat.MatchString(in.Name) {
		return fail(http.StatusBadRequest, "name must be 1-64 letters, digits, dots, dashes or underscores")
	}
	tok := auth.NewToken("ymr_")
	if err := s.guess(w, r, in.Code, func(hash string) error { return s.store.Join(r.Context(), hash, in.Name, auth.HashToken(tok)) }); err != nil {
		return err
	}
	if in.Replaces != "" {
		if err := s.store.ReplaceToken(r.Context(), auth.HashToken(in.Replaces)); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	if err := s.store.Audit(r.Context(), in.Name, "token.create", in.Name, "joined with a code", s.clientIP(r)); err != nil {
		return err
	}
	return reply(w, http.StatusCreated, map[string]string{"token": tok})
}

func (s *Server) installScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Write(deploy.InstallScript)
}

var programFormat = regexp.MustCompile(`^yamori-(linux|darwin|windows)-(amd64|arm64)$`)

// download hands out the program itself, so that machines need no internet access and always
// get the version of their server. A code or a token is required because the file is large.
func (s *Server) download(w http.ResponseWriter, r *http.Request) error {
	name := r.PathValue("name")
	if !programFormat.MatchString(name) {
		return store.ErrNotFound
	}
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok { // "yamori update"
		if _, err := s.store.TokenName(r.Context(), auth.HashToken(tok)); errors.Is(err, store.ErrNotFound) {
			return fail(http.StatusUnauthorized, "ingest token required")
		} else if err != nil {
			return err
		}
	} else if err := s.guess(w, r, r.Header.Get("Yamori-Code"), func(hash string) error { return s.store.Invited(r.Context(), hash) }); err != nil {
		return err
	}
	path := ""
	if s.cfg.Downloads != "" {
		path = filepath.Join(s.cfg.Downloads, name)
	}
	f, err := os.Open(path)
	if err != nil && name == "yamori-"+runtime.GOOS+"-"+runtime.GOARCH {
		if path, err = os.Executable(); err == nil {
			f, err = os.Open(path)
		}
	}
	if err != nil {
		return fail(http.StatusNotFound, "this server has no program for "+strings.TrimPrefix(name, "yamori-")+"; put it into the downloads directory")
	}
	defer f.Close()
	if info, err := f.Stat(); err == nil { // lets the other side notice when the file breaks off
		w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))
	io.Copy(w, f) // the answer has begun, so an error can no longer be reported
	return nil
}
