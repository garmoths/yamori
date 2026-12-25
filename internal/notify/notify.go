// Package notify sends new alerts to a chat such as Slack, Discord or Telegram, or to a phone with ntfy.
package notify

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"yamori/internal/build"
	"yamori/internal/detect"
	"yamori/internal/sigma"
)

const (
	queueSize = 1000
	maxListed = 10
	maxKnown  = 10_000
	lastTry   = 5 * time.Second // for what is still waiting when the program ends
	maxWait   = 24 * time.Hour  // alerts that could not be sent for this long are given up
	maxKept   = 500
)

// Webhook collects alerts for a short time and posts them as one message, so that an
// attack that raises twenty alerts does not send twenty messages.
type Webhook struct {
	url    string
	kind   string // "chat", "telegram" or "ntfy"
	chat   string // Telegram only
	level  int
	client *http.Client
	queue  chan detect.Alert
	wait   time.Duration
	retry  time.Duration
	pause  time.Duration // before undelivered alerts are tried again

	Link   string            // address of the interface, for links to the alerts
	Words  map[string]string // translations, nil for English
	Outbox Outbox            // remembers undelivered alerts across a restart, may be nil

	mu     sync.Mutex
	status Status
}

// Outbox keeps alerts that could not be delivered yet.
type Outbox interface {
	Load() []detect.Alert
	Save([]detect.Alert)
}

// Status tells an administrator whether messages arrive.
type Status struct {
	Sent    *time.Time `json:"sent"`    // the last message that arrived
	Problem string     `json:"problem"` // why the last one did not
	Waiting int        `json:"waiting"`
}

// Status returns the current state.
func (w *Webhook) Status() Status {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status
}

func (w *Webhook) note(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err != nil {
		w.status.Problem = err.Error()
		return
	}
	now := time.Now().UTC()
	w.status.Sent, w.status.Problem = &now, ""
}

// New validates the address. Only alerts at or above level are sent. Two services are recognized
// by their address: https://api.telegram.org/bot<token>/sendMessage?chat_id=<id> and
// https://ntfy.sh/<topic>, or ntfy+https://... for an ntfy server of one's own.
func New(address, level string) (*Webhook, error) {
	address, own := strings.CutPrefix(strings.TrimSpace(address), "ntfy+")
	u, err := url.Parse(address)
	if err != nil || u.Host == "" {
		return nil, errors.New("invalid webhook address") // the address is a secret: do not print it
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if local := err == nil && ip.IsLoopback(); u.Scheme != "https" && (u.Scheme != "http" || !local) {
		return nil, errors.New("the webhook address must use https")
	}
	l := slices.Index(sigma.Levels, level)
	if l < 0 {
		return nil, fmt.Errorf("unknown level %q", level)
	}
	kind, chat := "chat", ""
	switch {
	case own || u.Hostname() == "ntfy.sh":
		if kind = "ntfy"; strings.Trim(u.Path, "/") == "" {
			return nil, errors.New("the ntfy address needs a topic, for example https://ntfy.sh/my-topic")
		}
	case u.Hostname() == "api.telegram.org":
		kind, chat = "telegram", u.Query().Get("chat_id")
		if chat == "" || !strings.HasSuffix(u.Path, "/sendMessage") {
			return nil, errors.New("the Telegram address must look like https://api.telegram.org/bot<token>/sendMessage?chat_id=<id>")
		}
		u.RawQuery = ""
	}
	return &Webhook{url: u.String(), kind: kind, chat: chat, level: l, queue: make(chan detect.Alert, queueSize), wait: 5 * time.Second, retry: 2 * time.Second, pause: time.Minute,
		client: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// Add queues alerts without ever blocking detection.
func (w *Webhook) Add(alerts []detect.Alert) {
	for _, a := range alerts {
		if slices.Index(sigma.Levels, a.Level) < w.level {
			continue
		}
		select {
		case w.queue <- a:
		default:
			slog.Warn("notification queue is full, alert not sent", "alert", a.ID)
		}
	}
}

// Run delivers until ctx ends, and then what is still waiting, for at most lastTry.
func (w *Webhook) Run(ctx context.Context) {
	known := map[string]bool{} // alerts are published again when their counter grows
	var late []detect.Alert    // could not be delivered so far
	if w.Outbox != nil {
		late = w.Outbox.Load()
	}
	keep := func(as []detect.Alert) {
		as = slices.DeleteFunc(as, func(a detect.Alert) bool { return time.Since(a.LastSeen) > maxWait })
		if as = as[max(0, len(as)-maxKept):]; w.Outbox != nil && len(as)+len(late) > 0 {
			w.Outbox.Save(as)
		}
		late = as
		w.mu.Lock()
		w.status.Waiting = len(as)
		w.mu.Unlock()
	}
	keep(late)
	for {
		var batch []detect.Alert
		take := func(a detect.Alert) {
			if !known[a.ID] {
				if len(known) >= maxKnown {
					clear(known)
				}
				known[a.ID] = true
				batch = append(batch, a)
			}
		}
		var again <-chan time.Time
		if len(late) > 0 {
			again = time.After(w.pause)
		}
		select {
		case <-ctx.Done():
		case <-again:
			if err := w.post(ctx, w.message(late, true), urgent(late)); err == nil {
				w.note(nil)
				keep(nil)
			} else if ctx.Err() == nil {
				w.note(err)
				keep(late) // lets go of what has become too old
			}
			continue
		case a := <-w.queue:
			take(a)
		}
		if len(batch) == 0 && ctx.Err() == nil {
			continue
		}
		timer := time.After(w.wait)
	collect:
		for {
			select {
			case a := <-w.queue:
				take(a)
			case <-timer:
				break collect
			case <-ctx.Done():
				break collect
			}
		}
		if ctx.Err() == nil {
			if w.deliver(ctx, batch) {
				batch = nil
			} else if ctx.Err() == nil {
				keep(append(late, batch...))
				batch = nil
			}
		}
		if ctx.Err() != nil {
			for len(w.queue) > 0 {
				take(<-w.queue)
			}
			if len(batch) > 0 {
				last, cancel := context.WithTimeout(context.WithoutCancel(ctx), lastTry)
				if !w.deliver(last, batch) {
					keep(append(late, batch...))
				}
				cancel()
			}
			return
		}
	}
}

// Test sends a message at once and reports whether it arrived.
func (w *Webhook) Test(ctx context.Context) error {
	err := w.post(ctx, build.Name+": "+w.say("test message. New alerts will appear here."), false)
	w.note(err)
	return err
}

// say translates a text of this package.
func (w *Webhook) say(s string) string { return cmp.Or(w.Words[s], s) }

func urgent(as []detect.Alert) bool {
	return slices.ContainsFunc(as, func(a detect.Alert) bool { return a.Level == "critical" })
}

// payload is read by Slack and Mattermost ("text"), by Discord ("content") and by Telegram.
func (w *Webhook) payload(text string) []byte {
	switch w.kind {
	case "ntfy":
		return []byte(text)
	case "telegram":
		if r := []rune(text); len(r) > 4000 {
			text = string(r[:4000]) + "…"
		}
		b, _ := json.Marshal(map[string]any{"chat_id": w.chat, "text": text, "link_preview_options": map[string]any{"is_disabled": true}})
		return b
	}
	b, _ := json.Marshal(map[string]any{"text": text, "content": text, "allowed_mentions": map[string]any{"parse": []string{}}})
	return b
}

func (w *Webhook) deliver(ctx context.Context, batch []detect.Alert) bool {
	text := w.message(batch, false)
	var err error
	for i := range 4 {
		if err = w.post(ctx, text, urgent(batch)); err == nil {
			w.note(nil)
			return true
		}
		select {
		case <-ctx.Done():
		case <-time.After(w.retry << i):
		}
		if ctx.Err() != nil {
			break
		}
	}
	w.note(err)
	slog.Error("notification not delivered, tried again later", "alerts", len(batch), "err", err)
	return false
}

func (w *Webhook) post(ctx context.Context, text string, urgent bool) error {
	req, err := http.NewRequestWithContext(ctx, "POST", w.url, bytes.NewReader(w.payload(text)))
	if err != nil {
		return errors.New("invalid request")
	}
	req.Header.Set("Content-Type", "application/json")
	if w.kind == "ntfy" {
		req.Header.Set("Content-Type", "text/plain; charset=utf-8")
		req.Header.Set("Title", build.Name)
		if urgent {
			req.Header.Set("Priority", "urgent")
		}
	}
	res, err := w.client.Do(req)
	if err != nil {
		var ue *url.Error // its text contains the secret address
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return err
	}
	defer res.Body.Close()
	io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("webhook answered %s", res.Status)
	}
	return nil
}

// clean keeps log content from acting as markup. A user name such as "<!channel>" would
// otherwise notify everyone, and one with a line break could forge a second alert.
var clean = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "`", "'", "\n", " ", "\r", " ", "@", "@\u200b", "*", "∗", "_", "\u200b_\u200b", "[", "(", "]", ")")

func (w *Webhook) message(batch []detect.Alert, late bool) string {
	batch = slices.Clone(batch)
	slices.SortStableFunc(batch, func(a, b detect.Alert) int {
		return slices.Index(sigma.Levels, b.Level) - slices.Index(sigma.Levels, a.Level)
	})
	var b strings.Builder
	what := "%s: %d new alerts"
	if len(batch) == 1 {
		what = "%s: %d new alert"
	}
	fmt.Fprintf(&b, w.say(what), build.Name, len(batch))
	if late {
		b.WriteString("\n" + w.say("Sent late, because this service could not be reached before."))
	}
	for i, a := range batch {
		if i == maxListed {
			fmt.Fprintf(&b, "\n"+w.say("and %d more"), len(batch)-i)
			break
		}
		level := strings.ToUpper(a.Level[:1]) + a.Level[1:]
		if w.Words == nil {
			level = strings.ToUpper(level)
		} else {
			level = strings.ToUpperSpecial(unicode.TurkishCase, w.say(level))
		}
		fmt.Fprintf(&b, "\n[%s] %s", level, clean.Replace(w.say(a.Title)))
		for _, k := range []string{"src_ip", "user", "host"} {
			if v := a.Entity[k]; v != "" {
				if r := []rune(v); len(r) > 80 {
					v = string(r[:80]) + "…"
				}
				fmt.Fprintf(&b, "  %s=%s", k, clean.Replace(v))
			}
		}
		if w.Link != "" {
			b.WriteString("\n" + w.Link + "/#/alerts/" + a.ID)
		}
	}
	return b.String()
}
