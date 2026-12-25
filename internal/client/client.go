// Package client talks to a Yamori server from other machines.
package client

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"yamori/internal/console"
	"yamori/internal/selfcert"
	"yamori/internal/sigma"
	"yamori/internal/store"
)

// Address checks and shortens the address of a server.
func Address(s string) (string, error) {
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil {
		return "", errors.New("this is not the address of a server: " + s)
	}
	ip, err := netip.ParseAddr(u.Hostname())
	local := u.Hostname() == "localhost" || err == nil && ip.IsLoopback()
	if u.Scheme != "https" && (u.Scheme != "http" || !local) {
		return "", errors.New("refusing to send logs or keys without TLS: use an https address")
	}
	return u.Scheme + "://" + u.Host + strings.TrimSuffix(u.Path, "/"), nil
}

var ErrPin = errors.New("the server has another key than expected. Either it was installed anew, or someone is between you and the server")

// HTTP returns a client that does not follow redirects, which could carry a key to another
// host. With a pin only the server that has this key is accepted, whoever signed for it.
func HTTP(pin string, timeout time.Duration) *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	if pin != "" {
		t.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(c tls.ConnectionState) error {
			if selfcert.PinOf(c.PeerCertificates[0]) != pin {
				return ErrPin
			}
			return nil
		}}
	}
	return &http.Client{Transport: t, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Pin asks a server for its key. known is true if the system trusts the certificate anyway.
func Pin(ctx context.Context, address string) (pin string, known bool, err error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" {
		return "", true, err
	}
	host := u.Host
	if u.Port() == "" {
		host += ":443"
	}
	dial := func(verify bool) (*tls.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		c, err := (&tls.Dialer{Config: &tls.Config{InsecureSkipVerify: !verify}}).DialContext(ctx, "tcp", host)
		if err != nil {
			return nil, err
		}
		return c.(*tls.Conn), nil
	}
	if c, err := dial(true); err == nil {
		c.Close()
		return "", true, nil
	}
	c, err := dial(false)
	if err != nil {
		return "", false, err
	}
	defer c.Close()
	return selfcert.PinOf(c.ConnectionState().PeerCertificates[0]), false, nil
}

// Profile is a saved connection.
type Profile struct {
	URL string `json:"url"`
	Key string `json:"key"`
	Pin string `json:"pin,omitempty"`
}

func profilePath() (string, error) {
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "yamori", "server.json"), err
}

var ErrNotConnected = errors.New("not connected to a server yet, run: yamori connect https://your-server:8787")

// Load reads the saved connection. YAMORI_URL, YAMORI_KEY and YAMORI_PIN take its place in scripts.
func Load() (p Profile, err error) {
	if p = (Profile{os.Getenv("YAMORI_URL"), os.Getenv("YAMORI_KEY"), os.Getenv("YAMORI_PIN")}); p.URL != "" && p.Key != "" {
		p.URL, err = Address(p.URL)
		return p, err
	}
	path, err := profilePath()
	if err != nil {
		return p, err
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return p, ErrNotConnected
	} else if err != nil {
		return p, err
	}
	return p, json.Unmarshal(b, &p)
}

func (p Profile) Save() (string, error) {
	path, err := profilePath()
	if err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path+".tmp", b, 0o600); err != nil {
		return "", err
	}
	return path, os.Rename(path+".tmp", path)
}

// Forget deletes the saved connection.
func Forget() error {
	path, err := profilePath()
	if err != nil {
		return err
	}
	return os.Remove(path)
}

// Client sends requests with a key or, after Login, with a session.
type Client struct {
	Profile
	http    *http.Client
	stream  *http.Client
	online  atomic.Bool
	changed chan struct{}
}

func New(p Profile) *Client {
	c := &Client{Profile: p, http: HTTP(p.Pin, 20*time.Second), stream: HTTP(p.Pin, 0), changed: make(chan struct{}, 1)}
	c.http.Jar, _ = cookiejar.New(nil)
	return c
}

// Patient allows requests that take the server minutes, such as a download.
func (c *Client) Patient() { c.http.Timeout = 11 * time.Minute }

// Error is an answer that reports a problem.
type Error struct {
	Status int
	Text   string `json:"error"`
	MFA    bool   `json:"mfa"`
	Enroll bool   `json:"enroll"`
}

func (e *Error) Error() string { return e.Text }

func (c *Client) request(ctx context.Context, method, path string, in any) (*http.Request, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, method, c.URL+"/api/v1"+path, body)
	if err != nil {
		return nil, err
	}
	if c.Key != "" {
		r.Header.Set("Authorization", "Bearer "+c.Key)
	}
	return r, nil
}

// Do sends in as JSON and reads the answer into out. Both may be nil.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	r, err := c.request(ctx, method, path, in)
	if err != nil {
		return err
	}
	res, err := c.http.Do(r)
	if err != nil {
		if errors.Is(err, ErrPin) {
			return ErrPin
		}
		return fmt.Errorf("the server does not answer: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		e := &Error{Status: res.StatusCode}
		json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(e)
		e.Text = cmp.Or(console.Clean(e.Text), "the server answered "+res.Status)
		return e
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(res.Body, 64<<20)).Decode(out)
}

// page is the most alerts the server gives at once.
const page = 1000

// List reads alerts, newest first.
func (c *Client) List(ctx context.Context, q url.Values) ([]store.StoredAlert, error) {
	var out struct{ Alerts []store.StoredAlert }
	return out.Alerts, c.Do(ctx, "GET", "/alerts?"+q.Encode(), nil, &out)
}

// All reads alerts of the least level and above, newest first. If there are more than the server
// gives at once, it asks level by level, so that many small alerts never hide a critical one.
func (c *Client) All(ctx context.Context, q url.Values, least int) ([]store.StoredAlert, error) {
	q = maps.Clone(q)
	q.Set("limit", strconv.Itoa(page))
	out, err := c.List(ctx, q)
	if err != nil {
		return nil, err
	}
	if len(out) == page {
		out = nil
		for _, l := range sigma.Levels[least:] {
			q.Set("level", l)
			as, err := c.List(ctx, q)
			if err != nil {
				return nil, err
			}
			out = append(out, as...)
		}
		slices.SortStableFunc(out, func(a, b store.StoredAlert) int { return b.LastSeen.Compare(a.LastSeen) })
	}
	return slices.DeleteFunc(out, func(a store.StoredAlert) bool { return slices.Index(sigma.Levels, a.Level) < least }), nil
}

// Follow reports new alerts until ctx ends and connects again when the connection breaks.
func (c *Client) Follow(ctx context.Context) {
	for ctx.Err() == nil {
		c.follow(ctx)
		c.online.Store(false)
		c.poke()
		select {
		case <-ctx.Done():
		case <-time.After(3 * time.Second):
		}
	}
}

func (c *Client) poke() {
	select {
	case c.changed <- struct{}{}:
	default:
	}
}

func (c *Client) follow(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	r, err := c.request(ctx, "GET", "/stream", nil)
	if err != nil {
		return
	}
	res, err := c.stream.Do(r)
	if err != nil {
		return
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return
	}
	c.online.Store(true)
	c.poke() // whatever happened while the connection was down
	// The server sends a sign of life every 20 seconds. Without one the connection is dead.
	dead := time.AfterFunc(time.Minute, cancel)
	defer dead.Stop()
	s := bufio.NewScanner(res.Body)
	s.Buffer(nil, 4<<20)
	for s.Scan() {
		dead.Reset(time.Minute)
		if strings.HasPrefix(s.Text(), "data:") {
			c.poke()
		}
	}
}

// The rest makes a Client the console.Board behind "yamori top".

func (c *Client) Name() string {
	u, err := url.Parse(c.URL)
	if err != nil {
		return c.URL
	}
	return u.Host
}
func (c *Client) Online() bool             { return c.online.Load() }
func (c *Client) Changed() <-chan struct{} { return c.changed }

func (c *Client) Alerts(ctx context.Context) ([]store.StoredAlert, map[string]int, error) {
	as, err := c.All(ctx, url.Values{"status": {"active"}}, 0)
	if err != nil || len(as) < page {
		return as, nil, err
	}
	var st struct{ Open map[string]int }
	return as, st.Open, c.Do(ctx, "GET", "/status", nil, &st)
}

func (c *Client) Detail(ctx context.Context, id string) (d console.Detail, err error) {
	return d, c.Do(ctx, "GET", "/alerts/"+url.PathEscape(id), nil, &d)
}

func (c *Client) SetStatus(ctx context.Context, id, status string) error {
	return c.Do(ctx, "PATCH", "/alerts", map[string]any{"ids": []string{id}, "status": status}, nil)
}
