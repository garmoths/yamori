package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"yamori/internal/detect"
	"yamori/internal/sigma"
	"yamori/internal/store"
)

func TestAddress(t *testing.T) {
	for in, want := range map[string]string{
		"https://siem.example.com:8787/": "https://siem.example.com:8787", "siem.example.com": "https://siem.example.com",
		"http://127.0.0.1:8787": "http://127.0.0.1:8787", "http://siem.example.com": "", "ftp://x": "", "": "", "https://a:b@x.example": "",
	} {
		if got, err := Address(in); got != want || (err == nil) != (want != "") {
			t.Errorf("Address(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

// Thousands of newer small alerts must not push an old critical one off the list.
func TestAllKeepsCritical(t *testing.T) {
	now := time.Now()
	made := func(level string, n int, ago time.Duration) (out []store.StoredAlert) {
		for i := range n {
			out = append(out, store.StoredAlert{Status: "open", Alert: detect.Alert{ID: fmt.Sprint(level, i), Level: level, LastSeen: now.Add(-ago)}})
		}
		return out
	}
	low, critical := made("low", page, 0), made("critical", 2, 48*time.Hour)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ymk_t" {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"bad \u001b[2J key"}`)
			return
		}
		if r.URL.Path == "/api/v1/status" {
			fmt.Fprint(w, `{"open":{"critical":2,"low":5000}}`)
			return
		}
		out := low // what a server with a limit answers: only the newest
		switch r.URL.Query().Get("level") {
		case "", "low":
		case "critical":
			out = critical
		default:
			out = nil
		}
		json.NewEncoder(w).Encode(map[string]any{"alerts": out})
	}))
	defer srv.Close()
	ctx := context.Background()
	c := New(Profile{URL: srv.URL, Key: "ymk_t"})
	as, total, err := c.Alerts(ctx)
	if err != nil || len(as) != page+2 || as[len(as)-1].Level != "critical" || total["low"] != 5000 {
		t.Errorf("%d alerts, total %v, %v", len(as), total, err)
	}
	if as, err := c.All(ctx, url.Values{}, len(sigma.Levels)-1); err != nil || len(as) != 2 {
		t.Errorf("only critical: %d, %v", len(as), err)
	}
	if _, err := New(Profile{URL: srv.URL, Key: "x"}).List(ctx, nil); err == nil || err.Error() != "bad ?[2J key" {
		t.Errorf("%q", err)
	}
}

func TestProfile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	for _, v := range []string{"YAMORI_URL", "YAMORI_KEY", "YAMORI_PIN"} {
		t.Setenv(v, "")
	}
	if _, err := Load(); err == nil {
		t.Error("connected without connecting")
	}
	want := Profile{URL: "https://a.example", Key: "ymk_t", Pin: "sha256//x"}
	path, err := want.Save()
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", info.Mode(), err)
	}
	if got, err := Load(); err != nil || got != want {
		t.Errorf("%+v %v", got, err)
	}
	if err := Forget(); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(); err == nil {
		t.Error("still connected")
	}
}
