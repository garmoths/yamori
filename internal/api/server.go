// Package api serves the HTTP interface.
package api

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"yamori/internal/auth"
	"yamori/internal/detect"
	"yamori/internal/enrich"
	"yamori/internal/event"
	"yamori/internal/pipeline"
	"yamori/internal/receive"
	"yamori/internal/ruleset"
	"yamori/internal/store"
)

const (
	sessionTTL  = 12 * time.Hour
	maxBody     = 64 << 10
	maxIngest   = 10 << 20
	maxLines    = 50_000
	requestTime = 15 * time.Second
)

// Config holds deployment choices.
type Config struct {
	SecureCookies  bool           // set when served over TLS, directly or through a proxy
	TrustedProxies []netip.Prefix // peers whose X-Forwarded-For is believed
	Forward        func([]detect.Alert)
	WebDir         string // serves the interface from disk, for development
	SetupCode      string // allows creating the first administrator
	OnSetup        func() // runs once the first administrator exists
	Pin            string // public key of a certificate that no browser knows, for agents to check
	Downloads      string // directory with yamori programs for other systems
	MaxBytes       int64  // size at which the oldest events are deleted, shown to administrators
	Retention      time.Duration
}

type Server struct {
	cfg                  Config
	store                *store.Store
	pipe                 *pipeline.Pipeline
	manager              *ruleset.Manager
	active               sync.Map // token hash -> time of the last batch
	hub                  *hub
	byIP, byUser, byCode *auth.Limiter
	handler              http.Handler
	started              time.Time
	enricher             *enrich.Enricher
	listMu               sync.Mutex
	listVersion          string
	requireMFA           atomic.Bool
	frames               atomic.Pointer[string] // sites that may show the widget
	hook                 atomic.Pointer[webhook]
	hooks                sync.WaitGroup // running notifiers
	halfway              halfway
	syslog               *receive.Receiver // nil when not listening
	life                 context.Context   // ends with Shutdown
	end                  context.CancelFunc
}

// New wires the routes. Attach must be called before serving.
func New(cfg Config, st *store.Store) *Server {
	s := &Server{cfg: cfg, store: st, hub: newHub(), started: time.Now(), enricher: enrich.New(),
		byIP: auth.NewLimiter(20, 5*time.Minute), byUser: auth.NewLimiter(10, 5*time.Minute), byCode: auth.NewLimiter(5, 5*time.Minute)}
	s.life, s.end = context.WithCancel(context.Background())
	mux := http.NewServeMux()
	if cfg.WebDir != "" {
		mux.Handle("GET /", fromDisk(cfg.WebDir))
	} else {
		mux.HandleFunc("GET /", static)
	}
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("POST /api/v1/ingest", wrap(s.ingest))
	mux.HandleFunc("POST /api/v1/login", wrap(s.login))
	mux.HandleFunc("POST /api/v1/heartbeat", wrap(s.heartbeat))
	mux.HandleFunc("GET /api/v1/setup", wrap(s.setupState))
	mux.HandleFunc("POST /api/v1/setup", wrap(s.setup))
	mux.HandleFunc("POST /api/v1/join", wrap(s.join))
	mux.HandleFunc("GET /install.sh", s.installScript)
	mux.HandleFunc("GET /download/{name}", wrap(s.download))

	route := func(pattern string, need auth.Role, h func(http.ResponseWriter, *http.Request, store.User) error) {
		mux.HandleFunc(pattern, wrap(func(w http.ResponseWriter, r *http.Request) error {
			u, err := s.who(r)
			if err != nil {
				return err
			}
			least := need
			if need == noKeys {
				if least = auth.Viewer; u.Key != "" {
					return fail(http.StatusForbidden, "sign in with a password for this")
				}
			}
			if roleOf(u) < least {
				return fail(http.StatusForbidden, "your role does not allow this")
			}
			// Until two-step login is set up, only the account itself can be reached.
			if s.requireMFA.Load() && !u.MFA && u.Key == "" && !strings.HasPrefix(r.URL.Path, "/api/v1/me") && r.URL.Path != "/api/v1/logout" {
				return reply(w, http.StatusForbidden, map[string]any{"error": "two-step login is required here, set it up first", "enroll": true})
			}
			return h(w, r, u)
		}))
	}
	route("POST /api/v1/logout", noKeys, s.logout)
	route("GET /api/v1/me", auth.Status, s.me)
	route("GET /api/v1/status", auth.Status, s.status)
	route("GET /api/v1/keys", noKeys, s.keys)
	route("POST /api/v1/keys", noKeys, s.addKey)
	route("DELETE /api/v1/keys/{id}", noKeys, s.deleteKey)
	route("DELETE /api/v1/key", auth.Status, s.dropKey)
	route("POST /api/v1/me/password", noKeys, s.changePassword)
	route("POST /api/v1/me/mfa/new", noKeys, s.newMFA)
	route("POST /api/v1/me/mfa", noKeys, s.enableMFA)
	route("DELETE /api/v1/me/mfa", noKeys, s.disableMFA)
	route("GET /api/v1/stats", auth.Viewer, s.stats)
	route("GET /api/v1/events", auth.Viewer, s.events)
	route("GET /api/v1/events/export", auth.Viewer, s.exportEvents)
	route("GET /api/v1/alerts/export", auth.Viewer, s.exportAlerts)
	route("GET /api/v1/alerts", auth.Viewer, s.alerts)
	route("GET /api/v1/incidents", auth.Viewer, s.incidents)
	route("GET /api/v1/alerts/{id}", auth.Viewer, s.alert)
	route("PATCH /api/v1/alerts", auth.Analyst, s.updateAlerts)
	route("GET /api/v1/incidents/{id}", auth.Viewer, s.incident)
	route("GET /api/v1/people", auth.Viewer, s.people)
	route("GET /api/v1/assets", auth.Viewer, s.assets)
	route("GET /api/v1/assets/{kind}", auth.Viewer, s.asset)
	route("GET /api/v1/events/summary", auth.Viewer, s.summary)
	route("GET /api/v1/searches", auth.Viewer, s.searches)
	route("POST /api/v1/searches", auth.Analyst, s.saveSearch)
	route("DELETE /api/v1/searches/{id}", auth.Analyst, s.deleteSearch)
	route("GET /api/v1/mutes", auth.Viewer, s.mutes)
	route("POST /api/v1/mutes", auth.Analyst, s.addMute)
	route("DELETE /api/v1/mutes/{id}", auth.Analyst, s.deleteMute)
	route("GET /api/v1/rules", auth.Viewer, s.rules)
	route("GET /api/v1/rules/{id}", auth.Viewer, s.rule)
	route("POST /api/v1/rules/test", auth.Analyst, s.testRule)
	route("POST /api/v1/rules", auth.Admin, s.saveRule)
	route("DELETE /api/v1/rules/{id}", auth.Admin, s.deleteRule)
	route("PUT /api/v1/rules/{id}/enabled", auth.Admin, s.switchRule)
	route("GET /api/v1/packs", auth.Viewer, s.packs)
	route("PUT /api/v1/packs", auth.Admin, s.usePack)
	route("POST /api/v1/packs/test", auth.Admin, s.testPack)
	route("GET /api/v1/lists", auth.Viewer, s.lists)
	route("POST /api/v1/lists", auth.Admin, s.saveList)
	route("DELETE /api/v1/lists/{id}", auth.Admin, s.deleteList)
	route("GET /api/v1/lists/matches", auth.Viewer, s.searchLists)
	route("GET /api/v1/settings", auth.Admin, s.settings)
	route("PATCH /api/v1/settings", auth.Admin, s.saveSettings)
	route("POST /api/v1/settings/webhook/test", auth.Admin, s.testWebhook)
	route("GET /api/v1/system", auth.Admin, s.system)
	route("GET /api/v1/stream", auth.Viewer, s.stream)
	route("GET /api/v1/audit", auth.Admin, s.audit)
	route("GET /api/v1/tokens", auth.Admin, s.tokens)
	route("GET /api/v1/syslog", auth.Admin, s.syslogStatus)
	route("POST /api/v1/tokens", auth.Admin, s.addToken)
	route("DELETE /api/v1/tokens/{id}", auth.Admin, s.revokeToken)
	route("POST /api/v1/invites", auth.Admin, s.addInvite)
	route("GET /api/v1/users", auth.Admin, s.users)
	route("POST /api/v1/users", auth.Admin, s.addUser)
	route("PUT /api/v1/users/{id}", auth.Admin, s.updateUser)
	route("DELETE /api/v1/users/{id}/mfa", auth.Admin, s.resetMFA)

	// Rejects cross-site state changes using Sec-Fetch-Site and Origin; together with
	// SameSite=Strict cookies this covers CSRF without tokens.
	s.handler = s.headers(http.NewCrossOriginProtection().Handler(mux), cfg.SecureCookies)
	return s
}

// Attach connects the pipeline, which itself needs Notify, and the rules it runs.
func (s *Server) Attach(p *pipeline.Pipeline, m *ruleset.Manager) error {
	s.pipe, s.manager = p, m
	m.Use(p)
	known, err := s.store.Logins(s.life)
	if err != nil {
		return err
	}
	s.enricher.Remember(enrich.NewLogins(known, func(l enrich.Login) error { return s.store.SaveLogin(context.Background(), l) }))
	p.Enrich(func(ev *event.Event) { s.enricher.Apply(ev); m.Saw(ev) })
	return errors.Join(s.loadLists(s.life), s.loadSettings(s.life))
}

// Notify pushes alerts to connected browsers and to the webhook, if there is one.
func (s *Server) Notify(a []detect.Alert) {
	a, _ = s.store.Unmuted(a)
	s.hub.publish(a)
	s.forward(a)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.handler.ServeHTTP(w, r) }

// Shutdown ends live streams so that http.Server.Shutdown can finish.
func (s *Server) Shutdown() {
	s.end()
	s.hub.close()
}

func (s *Server) headers(next http.Handler, secure bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; frame-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors "+s.mayFrame(r))
		h.Set("X-Content-Type-Options", "nosniff")
		if secure {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		} else {
			h.Set("Cache-Control", "no-cache")
		}
		next.ServeHTTP(w, r)
	})
}

type httpError struct {
	code int
	msg  string
}

func (e *httpError) Error() string { return e.msg }

func fail(code int, msg string) error { return &httpError{code, msg} }

// wrap maps errors to responses. Anything unexpected is logged and hidden from the client.
func wrap(h func(http.ResponseWriter, *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		err := h(w, r)
		if err == nil {
			return
		}
		var he *httpError
		var tooBig *http.MaxBytesError
		switch {
		case errors.As(err, &he):
		case errors.As(err, &tooBig):
			he = &httpError{http.StatusRequestEntityTooLarge, "request is too large"}
		case errors.Is(err, store.ErrNotFound):
			he = &httpError{http.StatusNotFound, "not found"}
		case errors.Is(err, store.ErrExists), errors.Is(err, store.ErrLastAdmin):
			he = &httpError{http.StatusConflict, err.Error()}
		case errors.Is(err, context.DeadlineExceeded):
			he = &httpError{http.StatusGatewayTimeout, "query took too long, narrow the time range"}
		case r.Context().Err() != nil:
			return // the client is gone
		default:
			slog.Error("request failed", "method", r.Method, "path", r.URL.Path, "err", err)
			he = &httpError{http.StatusInternalServerError, "internal error"}
		}
		reply(w, he.code, map[string]string{"error": he.msg})
	}
}

func reply(w http.ResponseWriter, code int, v any) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
	return nil
}

// send answers with a list, compressed if it is long. That is safe, because the lists hold no
// session or token, and other sites cannot make a browser ask for them with its cookie.
func send(w http.ResponseWriter, r *http.Request, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Vary", "Accept-Encoding")
	if len(b) < 2000 || !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Write(b)
		return nil
	}
	h.Set("Content-Encoding", "gzip")
	gz, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
	gz.Write(b)
	gz.Close()
	return nil
}

func body(w http.ResponseWriter, r *http.Request, v any) error { return bodyUpTo(w, r, v, maxBody) }

func bodyUpTo(w http.ResponseWriter, r *http.Request, v any, limit int64) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return err
		}
		return fail(http.StatusBadRequest, "invalid request body")
	}
	return nil
}

// clientIP walks X-Forwarded-For from the right and stops at the first untrusted hop,
// so a client cannot choose its own address by sending the header.
func (s *Server) clientIP(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	ip := ap.Addr().Unmap()
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && s.trusted(ip); i-- {
		next, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		ip = next.Unmap()
	}
	return ip.String()
}

func (s *Server) trusted(ip netip.Addr) bool {
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) cookieName() string {
	if s.cfg.SecureCookies {
		return "__Host-yamori" // the browser enforces Secure, Path=/ and no Domain
	}
	return "yamori"
}

func (s *Server) session(r *http.Request) (store.User, error) {
	c, err := r.Cookie(s.cookieName())
	if err != nil {
		return store.User{}, fail(http.StatusUnauthorized, "sign in required")
	}
	u, err := s.store.SessionUser(r.Context(), auth.HashToken(c.Value))
	if errors.Is(err, store.ErrNotFound) {
		return u, fail(http.StatusUnauthorized, "sign in required")
	}
	return u, err
}

// who accepts an API key instead of a session.
func (s *Server) who(r *http.Request) (store.User, error) {
	if h := r.Header.Get("Authorization"); h != "" {
		return s.keyUser(r, h)
	}
	return s.session(r)
}

func (s *Server) setCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: s.cfg.SecureCookies, SameSite: http.SameSiteStrictMode})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) error {
	var in struct{ Name, Password, Code string }
	if err := body(w, r, &in); err != nil {
		return err
	}
	ip := s.clientIP(r)
	name := strings.ToLower(in.Name)
	if len(in.Name) > 64 || len(in.Password) > 256 {
		return fail(http.StatusUnauthorized, "wrong name or password")
	}
	// The account limit is keyed with the address too: keyed by name alone, anyone could
	// lock a known user out.
	from := detect.Site(ip) // whoever has an IPv6 network could use another address each time
	if !s.byIP.Allow(from) || !s.byUser.Allow(from+"|"+name) {
		s.observeLogin(in.Name, ip, "blocked")
		w.Header().Set("Retry-After", "300")
		return fail(http.StatusTooManyRequests, "too many attempts, try again in a few minutes")
	}
	u, err := s.store.UserByName(r.Context(), in.Name)
	ok := false
	switch {
	case errors.Is(err, store.ErrNotFound):
		auth.VerifyDummy(in.Password)
	case err != nil:
		return err
	default:
		ok = auth.VerifyPassword(in.Password, u.Password) && !u.Disabled
	}
	if !ok {
		s.observeLogin(in.Name, ip, "failure")
		if err := s.store.Audit(r.Context(), in.Name, "login.failed", "", "", ip); err != nil {
			return err
		}
		return fail(http.StatusUnauthorized, "wrong name or password")
	}
	if u.MFA {
		if in.Code == "" {
			if err := s.store.Audit(r.Context(), u.Name, "login.password", "", "", ip); err != nil {
				return err
			}
			s.halfway.begin(ip+"|"+name, halfwayTime, func() { s.observeLogin(u.Name, ip, "unfinished") })
			return reply(w, http.StatusUnauthorized, map[string]any{"error": "enter the code from your authenticator app", "mfa": true})
		}
		if ok, err := s.checkCode(r, u, in.Code); err != nil {
			return err
		} else if !ok { // the password is right, so it is probably known to someone else
			s.observeLogin(in.Name, ip, "failure")
			if err := s.store.Audit(r.Context(), u.Name, "login.failed", "", "wrong code", ip); err != nil {
				return err
			}
			return reply(w, http.StatusUnauthorized, map[string]any{"error": "wrong code", "mfa": true})
		}
		s.byCode.Reset(strconv.FormatInt(u.ID, 10))
	}
	s.byUser.Reset(from + "|" + name)
	s.halfway.end(ip + "|" + name)
	s.observeLogin(u.Name, ip, "success")
	tok := auth.NewToken("")
	if err := errors.Join(s.store.AddSession(r.Context(), auth.HashToken(tok), u.ID, time.Now().Add(sessionTTL)),
		s.store.Audit(r.Context(), u.Name, "login", "", "", ip)); err != nil {
		return err
	}
	s.setCookie(w, tok, int(sessionTTL.Seconds()))
	return s.me(w, r, u)
}

// halfwayTime is how long someone may look for the phone after the password was right.
const halfwayTime = 5 * time.Minute

// halfway remembers sign-ins with the right password whose second step is still missing. If it
// never comes, the password is probably known to someone else.
type halfway struct {
	mu      sync.Mutex
	waiting map[string]*time.Timer
}

func (h *halfway) begin(key string, wait time.Duration, report func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.waiting[key] != nil || len(h.waiting) >= 1000 {
		return
	}
	if h.waiting == nil {
		h.waiting = map[string]*time.Timer{}
	}
	h.waiting[key] = time.AfterFunc(wait, func() {
		h.mu.Lock()
		_, open := h.waiting[key]
		delete(h.waiting, key)
		h.mu.Unlock()
		if open {
			report()
		}
	})
}

func (h *halfway) end(key string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if t := h.waiting[key]; t != nil {
		t.Stop()
		delete(h.waiting, key)
	}
}

// observeLogin feeds Yamori's own sign-ins to the detection pipeline.
func (s *Server) observeLogin(name, ip, outcome string) {
	now := time.Now().UTC()
	_, err := s.pipe.Submit([]*event.Event{{ID: event.NewID(), Time: now, Received: now, Host: "yamori",
		Source: event.LogSource{Product: "yamori", Service: "auth"}, Message: "yamori login " + outcome,
		Fields: map[string]any{"action": "login", "outcome": outcome, "user": name, "src_ip": ip}}})
	if err != nil {
		slog.Warn("login event dropped", "err", err)
	}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, u store.User) error {
	c, _ := r.Cookie(s.cookieName())
	if err := errors.Join(s.store.DeleteSession(r.Context(), auth.HashToken(c.Value)),
		s.store.Audit(r.Context(), u.Name, "logout", "", "", s.clientIP(r))); err != nil {
		return err
	}
	s.setCookie(w, "", -1)
	return reply(w, http.StatusOK, struct{}{})
}

func (s *Server) me(w http.ResponseWriter, _ *http.Request, u store.User) error {
	return reply(w, http.StatusOK, struct {
		store.User
		MustEnroll bool `json:"must_enroll,omitempty"`
	}{u, s.requireMFA.Load() && !u.MFA})
}
