package api

import (
	"fmt"
	"strings"
	"testing"

	"nazar/internal/detect"
	"nazar/internal/sigma"
	"nazar/rules"
)

// The bundled rules about Nazar itself need a running server, so they are tested here
// and not with the simulated intrusion.
func TestNazarDetectsAttacksOnItself(t *testing.T) {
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
	if fired("Brute Force Against Nazar") {
		t.Error("alert below the threshold")
	}
	e.as("").do("POST", "/api/v1/login", `{"name":"admin","password":"wrong wrong wrong"}`)
	e.stored(5)
	if !fired("Brute Force Against Nazar") {
		t.Error("password guessing against Nazar raised no alert")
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
