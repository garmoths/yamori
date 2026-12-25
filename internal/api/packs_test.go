package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"yamori/internal/event"
	"yamori/internal/ruleset"
)

func TestPackEndpoints(t *testing.T) {
	e := setup(t)
	admin := e.as("admin")
	ev := func() *event.Event {
		return &event.Event{ID: event.NewID(), Time: time.Now(), Source: event.LogSource{Product: "linux", Service: "sshd"}, Fields: map[string]any{"outcome": "failure", "src_ip": "1.1.1.1"}}
	}
	done, err := e.pipe.Submit([]*event.Event{ev(), ev()})
	if err != nil || <-done != nil {
		t.Fatal(err)
	}
	read := func(method, path, body string, out any) {
		t.Helper()
		code, b := admin.do(method, "/api/v1"+path, body)
		if err := json.Unmarshal([]byte(b), out); code != 200 || err != nil {
			t.Errorf("%s %s: %d %s", method, path, code, b)
		}
	}
	var state struct {
		Pack     string
		Own      int
		Download int64
		Areas    []struct {
			Name string
			Seen bool
		}
	}
	if read("GET", "/packs", "", &state); state.Pack != "basic" || state.Own != 1 || state.Download == 0 || !state.Areas[1].Seen || state.Areas[3].Seen {
		t.Errorf("%+v", state)
	}
	var trial struct {
		Scanned, Now, Then int
		Top                []packHit
	}
	if read("POST", "/packs/test", `{"pack":"basic"}`, &trial); trial.Scanned != 2 || trial.Now != 1 || trial.Then != 1 || trial.Top == nil || len(trial.Top) != 0 {
		t.Errorf("%+v", trial)
	}
	read("PUT", "/packs", `{"pack":"basic"}`, &state)
	if _, b := admin.do("GET", "/api/v1/audit", ""); !strings.Contains(b, "rules.pack") {
		t.Error("the change is not in the audit log")
	}
	for _, x := range [][2]string{{"PUT", "/packs"}, {"POST", "/packs/test"}} {
		if code, _ := admin.do(x[0], "/api/v1"+x[1], `{"pack":"huge"}`); code != 422 {
			t.Errorf("unknown pack: %d", code)
		}
	}
}

// The server gives a request a minute. A slow line may need longer for the rules.
func TestSlowDownload(t *testing.T) {
	e := setup(t)
	old := ruleset.Community
	defer func() { ruleset.Community = old }()
	ended := make(chan error, 1)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			ended <- r.Context().Err()
		case <-time.After(600 * time.Millisecond):
			ended <- nil
		}
	}))
	defer slow.Close()
	ruleset.Community.URL = slow.URL
	short := httptest.NewUnstartedServer(e.srv)
	short.Config.ReadTimeout = 200 * time.Millisecond
	short.Start()
	defer short.Close()
	e.http = short
	if code, b := e.as("admin").do("PUT", "/api/v1/packs", `{"pack":"balanced"}`); code != 502 || !strings.Contains(b, "not the one") {
		t.Errorf("%d %s", code, b)
	}
	if err := <-ended; err != nil {
		t.Errorf("the download was cut off: %v", err)
	}
}
