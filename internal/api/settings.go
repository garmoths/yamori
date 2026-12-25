package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"yamori/internal/detect"
	"yamori/internal/enrich"
	"yamori/internal/event"
	"yamori/internal/notify"
	"yamori/internal/store"
	"yamori/web"
)

const (
	maxListBody  = 16 << 20
	maxListItems = 250_000
	maxLists     = 30
)

// loadSettings applies what administrators have configured in the browser.
func (s *Server) loadSettings(ctx context.Context) error {
	v, err := s.store.Setting(ctx, "require_mfa")
	if err != nil {
		return err
	}
	s.requireMFA.Store(v == "1")
	sites, err := s.store.Setting(ctx, "frames")
	if err != nil {
		return err
	}
	s.frames.Store(&sites)
	address, err := s.store.SecretSetting(ctx, "webhook")
	if err != nil {
		return err
	}
	level, err := s.store.Setting(ctx, "webhook_level")
	if err != nil {
		return err
	}
	return s.useWebhook(ctx, address, level)
}

// outbox keeps undelivered alerts in the settings.
type outbox struct {
	st   *store.Store
	name string
}

func (o outbox) Load() (as []detect.Alert) {
	v, err := o.st.Setting(context.Background(), o.name)
	if err == nil && v != "" {
		err = json.Unmarshal([]byte(v), &as)
	}
	if err != nil {
		slog.Error("undelivered notifications not read", "err", err)
	}
	return as
}

func (o outbox) Save(as []detect.Alert) {
	for i := range as {
		as[i].EventIDs = nil // the message does not need them
	}
	b, _ := json.Marshal(as)
	if err := o.st.SetSetting(context.Background(), o.name, string(b)); err != nil {
		slog.Error("undelivered notifications not stored", "err", err)
	}
}

// Outbox is for the notifier that was set up on the command line.
func (s *Server) Outbox() notify.Outbox { return outbox{s.store, "outbox_file"} }

// messages are the words that only notifications use.
var messages = map[string]string{
	"%s: %d new alert": "%s: %d yeni alarm", "%s: %d new alerts": "%s: %d yeni alarm", "and %d more": "ve %d tane daha",
	"Sent late, because this service could not be reached before.": "Geç gönderildi, çünkü bu hizmete daha önce ulaşılamadı.",
	"test message. New alerts will appear here.":                   "deneme mesajı. Yeni alarmlar burada görünecek.",
}

// webhook is a running notifier that can be replaced.
type webhook struct {
	*notify.Webhook
	stop context.CancelFunc
}

func (s *Server) useWebhook(ctx context.Context, address, level string) error {
	var next *webhook
	if address != "" {
		w, err := notify.New(address, level)
		if err != nil {
			return err
		}
		link, err1 := s.store.Setting(ctx, "public_url")
		lang, err2 := s.store.Setting(ctx, "webhook_lang")
		if err := errors.Join(err1, err2); err != nil {
			return err
		}
		if w.Link, w.Outbox = link, (outbox{s.store, "outbox"}); lang == "tr" {
			w.Words = maps.Clone(web.Turkish())
			maps.Copy(w.Words, messages)
		}
		ctx, stop := context.WithCancel(context.Background())
		next = &webhook{w, stop}
		s.hooks.Go(func() { w.Run(ctx) })
	}
	if old := s.hook.Swap(next); old != nil {
		old.stop()
	}
	return nil
}

// FinishNotifications sends what is still waiting. It must run after the pipeline was closed,
// because that can raise the last alerts.
func (s *Server) FinishNotifications() {
	if h := s.hook.Swap(nil); h != nil {
		h.stop()
	}
	s.hooks.Wait()
}

type settingsView struct {
	RequireMFA   bool   `json:"require_mfa"`
	Webhook      string `json:"webhook"` // only the host: the rest of the address is a secret
	WebhookLevel string `json:"webhook_level"`
	WebhookFixed bool   `json:"webhook_fixed"` // another one was given on the command line
	Frames       string `json:"frames"`        // sites that may show the widget, separated by spaces
	PublicURL    string `json:"public_url"`    // where browsers reach this server, for links in messages
	WebhookLang  string `json:"webhook_lang"`

	Delivery *notify.Status `json:"delivery,omitempty"`
}

func (s *Server) settings(w http.ResponseWriter, r *http.Request, _ store.User) error {
	address, err := s.store.SecretSetting(r.Context(), "webhook")
	if err != nil {
		return err
	}
	level, err := s.store.Setting(r.Context(), "webhook_level")
	if err != nil {
		return err
	}
	v := settingsView{RequireMFA: s.requireMFA.Load(), WebhookLevel: level, WebhookFixed: s.cfg.Forward != nil, Frames: *s.frames.Load()}
	if v.WebhookLevel == "" {
		v.WebhookLevel = "high"
	}
	if v.PublicURL, err = s.store.Setting(r.Context(), "public_url"); err != nil {
		return err
	}
	if v.WebhookLang, err = s.store.Setting(r.Context(), "webhook_lang"); err != nil {
		return err
	}
	if h := s.hook.Load(); h != nil {
		st := h.Status()
		v.Delivery = &st
	}
	address = strings.TrimPrefix(address, "ntfy+")
	if u, err := url.Parse(address); err == nil {
		v.Webhook = u.Host
	}
	return reply(w, http.StatusOK, v)
}

func (s *Server) saveSettings(w http.ResponseWriter, r *http.Request, u store.User) error {
	var in struct {
		RequireMFA   *bool   `json:"require_mfa"`
		Webhook      *string `json:"webhook"`
		WebhookLevel *string `json:"webhook_level"`
		Frames       *string `json:"frames"`
		PublicURL    *string `json:"public_url"`
		WebhookLang  *string `json:"webhook_lang"`
	}
	if err := body(w, r, &in); err != nil {
		return err
	}
	ctx, ip := r.Context(), s.clientIP(r)
	if in.RequireMFA != nil {
		v := ""
		if *in.RequireMFA {
			if !u.MFA {
				return fail(http.StatusConflict, "turn on two-step login for your own account first")
			}
			v = "1"
		}
		if err := errors.Join(s.store.SetSetting(ctx, "require_mfa", v), s.store.Audit(ctx, u.Name, "settings.change", "two-step login", map[bool]string{true: "required", false: "optional"}[*in.RequireMFA], ip)); err != nil {
			return err
		}
		s.requireMFA.Store(*in.RequireMFA)
	}
	if in.Frames != nil {
		sites, err := origins(*in.Frames)
		if err != nil {
			return err
		}
		if err := errors.Join(s.store.SetSetting(ctx, "frames", sites), s.store.Audit(ctx, u.Name, "settings.change", "panel addresses", sites, ip)); err != nil {
			return err
		}
		s.frames.Store(&sites)
	}
	if in.PublicURL != nil {
		site, err := origins(*in.PublicURL)
		if err != nil {
			return err
		}
		if strings.Contains(site, " ") {
			return fail(http.StatusBadRequest, "only one address is allowed")
		}
		if err := errors.Join(s.store.SetSetting(ctx, "public_url", site), s.store.Audit(ctx, u.Name, "settings.change", "public address", site, ip)); err != nil {
			return err
		}
	}
	if in.WebhookLang != nil {
		if *in.WebhookLang != "tr" && *in.WebhookLang != "en" {
			return fail(http.StatusBadRequest, "the language must be tr or en")
		}
		if err := s.store.SetSetting(ctx, "webhook_lang", *in.WebhookLang); err != nil {
			return err
		}
	}
	if in.Webhook != nil || in.WebhookLevel != nil || in.PublicURL != nil || in.WebhookLang != nil {
		address, err := s.store.SecretSetting(ctx, "webhook")
		if err != nil {
			return err
		}
		level, err := s.store.Setting(ctx, "webhook_level")
		if err != nil {
			return err
		}
		if in.Webhook != nil {
			address = strings.TrimSpace(*in.Webhook)
		}
		if in.WebhookLevel != nil {
			level = *in.WebhookLevel
		}
		if level == "" {
			level = "high"
		}
		if _, err := notify.New(address, level); address != "" && err != nil {
			return fail(http.StatusBadRequest, err.Error())
		}
		host := "removed"
		if p, err := url.Parse(strings.TrimPrefix(address, "ntfy+")); err == nil && address != "" {
			host = p.Host + ", " + level
		}
		if err := errors.Join(s.store.SetSecretSetting(ctx, "webhook", address), s.store.SetSetting(ctx, "webhook_level", level),
			s.store.Audit(ctx, u.Name, "settings.change", "notifications", host, ip), s.useWebhook(ctx, address, level)); err != nil {
			return err
		}
	}
	return s.settings(w, r, u)
}

func (s *Server) testWebhook(w http.ResponseWriter, r *http.Request, _ store.User) error {
	h := s.hook.Load()
	if h == nil {
		return fail(http.StatusConflict, "no address is set")
	}
	if err := h.Test(r.Context()); err != nil {
		return fail(http.StatusBadGateway, err.Error())
	}
	return reply(w, http.StatusOK, struct{}{})
}

// WatchLists loads the threat lists again after "yamori threat import" has changed them.
func (s *Server) WatchLists(ctx context.Context, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if err := s.loadLists(ctx); err != nil && ctx.Err() == nil {
				slog.Error("threat lists not loaded", "err", err)
			}
		}
	}
}

func (s *Server) loadLists(ctx context.Context) error {
	s.listMu.Lock()
	defer s.listMu.Unlock()
	v, err := s.store.ThreatVersion(ctx)
	if err != nil || v == s.listVersion {
		return err
	}
	items, err := s.store.ThreatItems(ctx)
	if err != nil {
		return err
	}
	s.enricher.Use(enrich.NewLists(items))
	s.listVersion = v
	return nil
}

func (s *Server) lists(w http.ResponseWriter, r *http.Request, _ store.User) error {
	ls, err := s.store.ThreatLists(r.Context())
	if err != nil {
		return err
	}
	return reply(w, http.StatusOK, map[string]any{"lists": ls})
}

func (s *Server) saveList(w http.ResponseWriter, r *http.Request, u store.User) error {
	var in struct{ Name, Text string }
	if err := bodyUpTo(w, r, &in, maxListBody); err != nil {
		return err
	}
	in.Name = strings.TrimSpace(in.Name)
	if !nameFormat.MatchString(in.Name) {
		return fail(http.StatusBadRequest, "name must be 1-64 letters, digits, dots, dashes or underscores")
	}
	items, skipped := enrich.Parse(in.Text)
	switch {
	case len(items) == 0:
		return fail(http.StatusUnprocessableEntity, "no address, domain or file hash was found")
	case len(items) > maxListItems:
		return fail(http.StatusUnprocessableEntity, "a list may hold 250000 entries")
	}
	ls, err := s.store.ThreatLists(r.Context())
	if err != nil {
		return err
	}
	if len(ls) >= maxLists {
		for _, l := range ls {
			if strings.EqualFold(l.Name, in.Name) {
				ls = nil
			}
		}
		if ls != nil {
			return fail(http.StatusConflict, "there may be 30 lists")
		}
	}
	if err := errors.Join(s.store.SaveThreatList(r.Context(), in.Name, items, u.Name),
		s.store.Audit(r.Context(), u.Name, "list.save", in.Name, "", s.clientIP(r)), s.loadLists(r.Context())); err != nil {
		return err
	}
	return reply(w, http.StatusOK, map[string]any{"count": len(items), "skipped": len(skipped), "examples": skipped[:min(5, len(skipped))]})
}

func (s *Server) deleteList(w http.ResponseWriter, r *http.Request, u store.User) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	name, err := s.store.DeleteThreatList(r.Context(), id)
	if err != nil {
		return err
	}
	if err := errors.Join(s.store.Audit(r.Context(), u.Name, "list.delete", name, "", s.clientIP(r)), s.loadLists(r.Context())); err != nil {
		return err
	}
	return reply(w, http.StatusOK, struct{}{})
}

// searchLists looks for the listed indicators in events that were stored before the lists were.
func (s *Server) searchLists(w http.ResponseWriter, r *http.Request, _ store.User) error {
	from, to, err := window(r)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), requestTime)
	defer cancel()
	items, err := s.store.ThreatItems(ctx)
	if err != nil {
		return err
	}
	type hit struct {
		Indicator string    `json:"indicator"`
		List      string    `json:"list"`
		Count     int       `json:"count"`
		First     time.Time `json:"first_seen"`
		Last      time.Time `json:"last_seen"`
	}
	l, hits := enrich.NewLists(items), map[string]*hit{}
	scanned, truncated, err := s.newest(ctx, from, to, func(page []*event.Event) {
		for _, ev := range page { // newest first
			ind, name, ok := l.Match(ev)
			if !ok {
				continue
			}
			h := hits[ind]
			if h == nil {
				h = &hit{Indicator: ind, List: name, Last: ev.Time}
				hits[ind] = h
			}
			h.Count++
			h.First = ev.Time
		}
	})
	if err != nil {
		return err
	}
	out := make([]*hit, 0, len(hits))
	for _, h := range hits {
		out = append(out, h)
	}
	slices.SortFunc(out, func(a, b *hit) int { return b.Last.Compare(a.Last) })
	return reply(w, http.StatusOK, map[string]any{"scanned": scanned, "truncated": truncated, "found": len(out), "hits": out[:min(200, len(out))]})
}

func (s *Server) forward(a []detect.Alert) {
	if s.cfg.Forward != nil {
		s.cfg.Forward(a)
	}
	if h := s.hook.Load(); h != nil {
		h.Add(a)
	}
}
