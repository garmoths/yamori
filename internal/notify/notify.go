// Package notify sends new alerts to a chat webhook such as Slack or Discord.
package notify

import (
	"bytes"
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
	"time"

	"yamori/internal/build"
	"yamori/internal/detect"
	"yamori/internal/sigma"
)

const (
	queueSize = 1000
	maxListed = 10
	maxKnown  = 10_000
	lastTry   = 5 * time.Second // for what is still waiting when the program ends
)

// Webhook collects alerts for a short time and posts them as one message, so that an
// attack that raises twenty alerts does not send twenty messages.
type Webhook struct {
	url    string
	level  int
	client *http.Client
	queue  chan detect.Alert
	wait   time.Duration
	retry  time.Duration
}

// New validates the address. Only alerts at or above level are sent.
func New(address, level string) (*Webhook, error) {
	u, err := url.Parse(strings.TrimSpace(address))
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
	return &Webhook{url: u.String(), level: l, queue: make(chan detect.Alert, queueSize), wait: 5 * time.Second, retry: 2 * time.Second,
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
		select {
		case <-ctx.Done():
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
		if ctx.Err() == nil && w.deliver(ctx, batch) {
			batch = nil
		}
		if ctx.Err() != nil {
			for len(w.queue) > 0 {
				take(<-w.queue)
			}
			if len(batch) > 0 {
				last, cancel := context.WithTimeout(context.WithoutCancel(ctx), lastTry)
				w.deliver(last, batch)
				cancel()
			}
			return
		}
	}
}

// Test sends a message at once and reports whether it arrived.
func (w *Webhook) Test(ctx context.Context) error {
	return w.post(ctx, payload(build.Name+": test message. New alerts will appear here."))
}

// payload is read by Slack and Mattermost ("text") and by Discord ("content").
func payload(text string) []byte {
	b, _ := json.Marshal(map[string]any{"text": text, "content": text, "allowed_mentions": map[string]any{"parse": []string{}}})
	return b
}

func (w *Webhook) deliver(ctx context.Context, batch []detect.Alert) bool {
	body := payload(message(batch))
	var err error
	for i := range 4 {
		if err = w.post(ctx, body); err == nil {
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
	slog.Error("notification not delivered", "alerts", len(batch), "err", err)
	return false
}

func (w *Webhook) post(ctx context.Context, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, "POST", w.url, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid request")
	}
	req.Header.Set("Content-Type", "application/json")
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

func message(batch []detect.Alert) string {
	batch = slices.Clone(batch)
	slices.SortStableFunc(batch, func(a, b detect.Alert) int {
		return slices.Index(sigma.Levels, b.Level) - slices.Index(sigma.Levels, a.Level)
	})
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %d new alert", build.Name, len(batch))
	if len(batch) > 1 {
		b.WriteByte('s')
	}
	for i, a := range batch {
		if i == maxListed {
			fmt.Fprintf(&b, "\nand %d more", len(batch)-i)
			break
		}
		fmt.Fprintf(&b, "\n[%s] %s", strings.ToUpper(a.Level), clean.Replace(a.Title))
		for _, k := range []string{"src_ip", "user", "host"} {
			if v := a.Entity[k]; v != "" {
				if r := []rune(v); len(r) > 80 {
					v = string(r[:80]) + "…"
				}
				fmt.Fprintf(&b, "  %s=%s", k, clean.Replace(v))
			}
		}
	}
	return b.String()
}
