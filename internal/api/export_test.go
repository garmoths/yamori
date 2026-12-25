package api

import (
	"encoding/csv"
	"fmt"
	"strings"
	"testing"
	"time"

	"yamori/internal/store"
)

func TestExport(t *testing.T) {
	t.Parallel()
	e := setup(t)
	viewer, tok := e.as("viewer"), "Bearer "+e.token()
	at := time.Now().UTC().Format("Jan _2 15:04:05")
	body := at + " h sshd[1]: Failed password for =cmd|x from 192.0.2.1 port 5 ssh2\n" + at + " h app[1]: \"a, b\"\n"
	if code, b := e.as("").do("POST", "/api/v1/ingest?format=syslog", body, "Authorization", tok, "Yamori-Zone", "+00:00"); code != 202 {
		t.Fatal(code, b)
	}
	code, b := viewer.do("GET", "/api/v1/events/export?format=csv&q=service:sshd", "")
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(b, "\uFEFF"))).ReadAll()
	if code != 200 || err != nil || len(rows) != 2 || rows[1][5] != "192.0.2.1" || rows[1][6] != "'=cmd|x" {
		t.Errorf("%d %v %q", code, err, rows)
	}
	if code, b := viewer.do("GET", "/api/v1/events/export?format=json", ""); code != 200 || strings.Count(b, "\n") != 2 || !strings.Contains(b, `"src_ip":"192.0.2.1"`) {
		t.Errorf("%d %s", code, b)
	}
	code, b = viewer.do("GET", "/api/v1/alerts/export?format=csv&status=active", "")
	if rows, err := csv.NewReader(strings.NewReader(b)).ReadAll(); code != 200 || err != nil || len(rows) != 2 || rows[1][3] != "SSH failure" {
		t.Errorf("%d %v %s", code, err, b)
	}
	for _, bad := range []string{"events/export", "events/export?format=xml", "events/export?format=csv&q=(", "alerts/export?format=csv&status=x"} {
		if code, _ := viewer.do("GET", "/api/v1/"+bad, ""); code != 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}
	entries, err := e.store.AuditLog(t.Context(), 50)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, x := range entries {
		if x.Action == "export" && x.Actor == "viewer" {
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d exports in the audit log, want 3", n)
	}
}

// The sender's clock counts, not the server's: many logs give the local time without a zone.
func TestSenderTimeZone(t *testing.T) {
	t.Parallel()
	e := setup(t)
	now := time.Now().UTC().Truncate(time.Second)
	line := now.In(time.FixedZone("", 9*3600)).Format("Jan _2 15:04:05") + " h app[1]: x\n"
	if code, b := e.as("").do("POST", "/api/v1/ingest?format=syslog", line, "Authorization", "Bearer "+e.token(), "Yamori-Zone", "+09:00"); code != 202 {
		t.Fatal(code, b)
	}
	if _, b := e.as("viewer").do("GET", "/api/v1/events?range=1h", ""); !strings.Contains(b, now.Format("2006-01-02T15:04:05")) {
		t.Errorf("want %v in %s", now, b)
	}
}

func TestCloudTrailFile(t *testing.T) {
	t.Parallel()
	e := setup(t)
	rec := func(name string) string {
		return fmt.Sprintf(`{"eventName":%q,"eventSource":"iam.amazonaws.com","eventTime":%q,"sourceIPAddress":"192.0.2.1"}`, name, time.Now().UTC().Format(time.RFC3339))
	}
	file := `{"Records":[` + rec("A") + "," + rec("B") + "," + rec("C") + "]}\n" + rec("D") + "\n"
	tok := "Bearer " + e.token()
	for range 2 { // a repeat is stored once
		if code, b := e.as("").do("POST", "/api/v1/ingest?format=cloudtrail", file, "Authorization", tok, "Yamori-Stream", strings.Repeat("a", 32), "Yamori-Offset", "0"); code != 202 || !strings.Contains(b, `"unparsed":0`) {
			t.Fatal(code, b)
		}
	}
	if n, err := e.store.CountEvents(t.Context(), time.Now().Add(-time.Hour)); n != 4 || err != nil {
		t.Errorf("%d events, %v", n, err)
	}
}

// After an alert is closed, the same attack is a new alert and not an update nobody sees.
func TestClosedAlertStartsAnew(t *testing.T) {
	t.Parallel()
	e := setup(t)
	admin, tok := e.as("admin"), "Bearer "+e.token()
	send := func() {
		t.Helper()
		line := time.Now().Format("Jan _2 15:04:05") + " h sshd[1]: Failed password for bob from 192.0.2.1 port 5 ssh2\n"
		if code, b := e.as("").do("POST", "/api/v1/ingest?format=syslog", line, "Authorization", tok); code != 202 {
			t.Fatal(code, b)
		}
	}
	send()
	as, err := e.store.Alerts(t.Context(), store.AlertQuery{Limit: 9})
	if err != nil || len(as) == 0 {
		t.Fatal(as, err)
	}
	if code, b := admin.do("PATCH", "/api/v1/alerts", fmt.Sprintf(`{"ids":[%q],"status":"resolved"}`, as[0].ID)); code != 200 {
		t.Fatal(code, b)
	}
	send()
	if as, err = e.store.Alerts(t.Context(), store.AlertQuery{Status: "active", Limit: 9}); err != nil || len(as) != 1 {
		t.Errorf("open alerts: %+v %v", as, err)
	}
	if code, b := admin.do("POST", "/api/v1/searches", `{"name":"mine","query":"x"}`); code != 201 && code != 200 {
		t.Fatal(code, b)
	}
	if code, b := admin.do("DELETE", "/api/v1/searches/1", ""); code != 200 {
		t.Fatal(code, b)
	}
	if entries, _ := e.store.AuditLog(t.Context(), 1); len(entries) != 1 || entries[0].Target != "mine" {
		t.Errorf("the audit log should name the search: %+v", entries)
	}
}
