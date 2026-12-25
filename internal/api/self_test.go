package api

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"yamori/internal/detect"
	"yamori/internal/sigma"
	"yamori/rules"
)

// The bundled rules about Yamori itself need a running server, so they are tested here
// and not with the simulated intrusion.
func TestYamoriDetectsAttacksOnItself(t *testing.T) {
	t.Parallel()
	e := setup(t)
	engine, err := sigma.LoadFS(rules.Files)
	if err != nil {
		t.Fatal(err)
	}
	e.pipe.SetDetector(detect.New(engine))
	an := e.as("analyst")
	fired := func(title string) bool {
		_, b := an.do("GET", "/api/v1/alerts", "")
		return strings.Contains(b, fmt.Sprintf("%q", title))
	}

	for range 4 {
		e.as("").do("POST", "/api/v1/login", `{"name":"admin","password":"wrong wrong wrong"}`)
	}
	e.stored(4)
	if fired("Brute Force Against Yamori") {
		t.Error("alert below the threshold")
	}
	e.as("").do("POST", "/api/v1/login", `{"name":"admin","password":"wrong wrong wrong"}`)
	e.stored(5)
	if !fired("Brute Force Against Yamori") {
		t.Error("password guessing against Yamori raised no alert")
	}

	tok := "Bearer " + e.token()
	before := e.pipe.Stats.Stored.Load()
	if code, b := e.as("").do("POST", "/api/v1/ingest?format=syslog", strings.Repeat("garbled\n", 49), "Authorization", tok); code != 202 {
		t.Fatalf("%d %s", code, b)
	}
	e.stored(before + 49)
	if fired("Many Unparsed Log Lines") {
		t.Error("alert below the threshold")
	}
	e.as("").do("POST", "/api/v1/ingest?format=syslog", "garbled\n", "Authorization", tok)
	e.stored(before + 50)
	if !fired("Many Unparsed Log Lines") {
		t.Error("a flood of unreadable lines raised no alert")
	}
}

func TestSilentAgentIsReportedOnce(t *testing.T) {
	t.Parallel()
	e := setup(t)
	engine, err := sigma.LoadFS(rules.Files)
	if err != nil {
		t.Fatal(err)
	}
	e.pipe.SetDetector(detect.New(engine))
	an, none, tok := e.as("analyst"), e.as(""), "Bearer "+e.token()
	if code, _ := none.do("POST", "/api/v1/heartbeat", "", "Authorization", "Bearer ymr_wrong"); code != 401 {
		t.Errorf("wrong token: %d", code)
	}
	ctx, long := context.Background(), time.Now().Add(-time.Hour)
	check := func(limit time.Duration, want int64, what string) {
		t.Helper()
		if err := e.srv.reportSilent(ctx, long, limit); err != nil {
			t.Fatal(err)
		}
		if got := e.pipe.Stats.Stored.Load(); got != want {
			t.Errorf("%s: %d events, want %d", what, got, want)
		}
	}
	check(0, 0, "an agent without heartbeats is not watched")
	beat := func() {
		t.Helper()
		if code, b := none.do("POST", "/api/v1/heartbeat", "", "Authorization", tok); code != 204 {
			t.Fatalf("%d %s", code, b)
		}
	}
	beat()
	check(time.Minute, 0, "recent heartbeat")
	if err := e.srv.reportSilent(ctx, time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	e.stored(1)
	check(0, 1, "reported twice")
	if _, b := an.do("GET", "/api/v1/alerts", ""); !strings.Contains(b, "Server Stopped Sending Logs") || !strings.Contains(b, `"host":"agent"`) {
		t.Errorf("no alert: %s", b)
	}
	beat()
	e.stored(2) // the return is recorded
	check(0, 3, "silent again")
}
