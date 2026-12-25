package api

import (
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"yamori/internal/build"
	"yamori/internal/store"
)

func TestStaticFiles(t *testing.T) {
	t.Parallel()
	e := setup(t)
	get := func(path string, headers ...string) (*http.Response, string) {
		req, _ := http.NewRequest("GET", e.http.URL+path, nil)
		for i := 0; i < len(headers); i += 2 {
			req.Header.Set(headers[i], headers[i+1])
		}
		res, err := (&http.Transport{DisableCompression: true}).RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}
	for path, kind := range map[string]string{"/": "text/html", "/app.js": "text/javascript", "/app.css": "text/css", "/mark.svg": "image/svg+xml"} {
		plain, text := get(path)
		packed, small := get(path, "Accept-Encoding", "gzip, br")
		if plain.StatusCode != 200 || !strings.HasPrefix(plain.Header.Get("Content-Type"), kind) || plain.Header.Get("Content-Encoding") != "" {
			t.Errorf("%s: %d %v", path, plain.StatusCode, plain.Header)
		}
		if packed.Header.Get("Content-Encoding") == "gzip" {
			z, err := gzip.NewReader(strings.NewReader(small))
			if err != nil {
				t.Fatal(err)
			}
			if b, _ := io.ReadAll(z); string(b) != text || len(small) >= len(text) {
				t.Errorf("%s: the compressed copy differs", path)
			}
			if packed.Header.Get("ETag") == plain.Header.Get("ETag") {
				t.Errorf("%s: both forms have one tag", path)
			}
		}
		if again, b := get(path, "Accept-Encoding", "gzip", "If-None-Match", packed.Header.Get("ETag")); again.StatusCode != 304 || b != "" {
			t.Errorf("%s was sent again: %d", path, again.StatusCode)
		}
	}
	for _, path := range []string{"/nothing", "/static/app.js", "/%2e%2e/embed.go", "/views"} {
		if res, _ := get(path); res.StatusCode != 404 {
			t.Errorf("%s: %d", path, res.StatusCode)
		}
	}
}

func TestSystem(t *testing.T) {
	t.Parallel()
	e := setup(t)
	tok, admin := e.token(), e.as("admin")
	for sent, want := range map[string]string{"1.2.3": `"version":"1.2.3"`, "<script>": `"version":""`} {
		if code, _ := e.as("").do("POST", "/api/v1/heartbeat", "", "Authorization", "Bearer "+tok, "Yamori-Version", sent); code != 204 {
			t.Fatalf("heartbeat: %d", code)
		}
		if _, b := admin.do("GET", "/api/v1/tokens", ""); !strings.Contains(b, want) {
			t.Errorf("version %q: %s", sent, b)
		}
	}
	if err := e.store.SetSetting(context.Background(), store.LastBackup, "2026-12-25T03:00:00Z"); err != nil {
		t.Fatal(err)
	}
	code, b := admin.do("GET", "/api/v1/system", "")
	for _, want := range []string{`"version":"` + build.Number + `"`, `"backup":"2026-12-25T03:00:00Z"`, `"used":`, `"disk_free":`} {
		if code != 200 || !strings.Contains(b, want) {
			t.Errorf("%d, no %s in %s", code, want, b)
		}
	}
	// A token may fetch the program for an update, a wrong one may not.
	for tk, want := range map[string]int{tok: 404, "ymr_wrong": 401} {
		if code, _ := e.as("").do("GET", "/download/yamori-windows-arm64", "", "Authorization", "Bearer "+tk); code != want {
			t.Errorf("download with %s: %d", tk, code)
		}
	}
}

func TestDiskAlertOnce(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	looks := make(chan uint64)
	go e.srv.WatchDisk(ctx, time.Millisecond, func(string) (uint64, uint64, error) { return <-looks, 100 << 30, nil })
	for _, free := range []uint64{50 << 30, 1 << 30, 1 << 30, 1 << 30, 50 << 30, 1 << 30, 1 << 30} {
		looks <- free
	}
	e.stored(2)
}
