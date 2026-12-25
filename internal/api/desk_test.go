package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"yamori/internal/risk"
	"yamori/internal/store"
)

func (e *env) attack(users ...string) {
	e.t.Helper()
	tok := e.token()
	lines := ""
	for _, u := range users {
		lines += time.Now().UTC().Format("Jan _2 15:04:05") + " web1 sshd[1]: Failed password for " + u + " from 203.0.113.9 port 5 ssh2\n"
	}
	if code, b := e.as("").do("POST", "/api/v1/ingest?format=syslog", lines, "Authorization", "Bearer "+tok); code != 202 {
		e.t.Fatalf("ingest: %d %s", code, b)
	}
}

func decode[T any](t *testing.T, b string) (v T) {
	t.Helper()
	if err := json.Unmarshal([]byte(b), &v); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	return v
}

func TestCaseWork(t *testing.T) {
	t.Parallel()
	e := setup(t)
	e.attack("root", "deploy")
	an := e.as("analyst")
	_, b := an.do("GET", "/api/v1/alerts", "")
	as := decode[struct{ Alerts []store.StoredAlert }](t, b).Alerts
	if len(as) != 2 {
		t.Fatalf("alerts: %s", b)
	}
	ids := `["` + as[0].ID + `","` + as[1].ID + `"]`
	for _, bad := range []string{`{"ids":[],"status":"open"}`, `{"ids":` + ids + `}`, `{"ids":` + ids + `,"assignee":"nobody"}`} {
		if code, b := an.do("PATCH", "/api/v1/alerts", bad); code != 400 {
			t.Errorf("%s: %d %s", bad, code, b)
		}
	}
	if code, b := an.do("PATCH", "/api/v1/alerts", `{"ids":`+ids+`,"status":"investigating","assignee":"admin","comment":"On it"}`); code != 200 {
		t.Fatalf("update: %d %s", code, b)
	}
	// Opening the incident by any of its alerts shows the same story.
	for _, a := range as {
		_, b = an.do("GET", "/api/v1/incidents/"+a.ID, "")
		got := decode[struct {
			Incident struct{ Alerts []store.StoredAlert }
			History  []store.Activity
		}](t, b)
		if len(got.Incident.Alerts) != 2 || len(got.History) != 5 || strings.Count(b, `"text":"On it"`) != 1 {
			t.Errorf("incident: %s", b)
		}
	}
	for q, want := range map[string]int{"assignee=ADMIN": 2, "assignee=none": 0, "status=active": 2, "status=open": 0, "q=deploy": 1, "q=203.0.113": 2, "q=%25": 0, "rule=r": 2, "rule=x": 0} {
		_, b = an.do("GET", "/api/v1/alerts?"+q, "")
		if n := len(decode[struct{ Alerts []store.StoredAlert }](t, b).Alerts); n != want {
			t.Errorf("%s: %d alerts, want %d", q, n, want)
		}
	}
	_, b = an.do("GET", "/api/v1/people", "")
	if !strings.Contains(b, `["admin","analyst","viewer"]`) {
		t.Errorf("people: %s", b)
	}
}

func TestAssets(t *testing.T) {
	t.Parallel()
	e := setup(t)
	e.attack("root")
	c := e.as("viewer")
	for kind, name := range map[string]string{"host": "web1", "account": "root@web1", "address": "203.0.113.9"} {
		_, b := c.do("GET", "/api/v1/assets?kind="+kind, "")
		got := decode[struct{ Assets []risk.Entity }](t, b).Assets
		if len(got) != 1 || got[0].Name != name || got[0].Score == 0 || got[0].Reasons[0].Title != "SSH failure" {
			t.Errorf("%s: %s", kind, b)
		}
		if code, b := c.do("GET", "/api/v1/assets/"+kind+"?name="+name, ""); code != 200 || !strings.Contains(b, `"incidents":1`) {
			t.Errorf("%s: %d %s", name, code, b)
		}
	}
	if code, _ := c.do("GET", "/api/v1/assets/host?name=nope", ""); code != 404 {
		t.Errorf("unknown machine: %d", code)
	}
	if code, _ := c.do("GET", "/api/v1/assets?kind=x", ""); code != 400 {
		t.Errorf("unknown kind: %d", code)
	}
}

func TestSearchSummaryAndSavedSearches(t *testing.T) {
	t.Parallel()
	e := setup(t)
	e.attack("root", "root", "deploy")
	an := e.as("analyst")
	_, b := an.do("GET", "/api/v1/events/summary?q=outcome:failure", "")
	sum := decode[struct{ Summary store.Summary }](t, b).Summary
	if sum.Total != 3 || len(sum.Buckets) != 60 || !strings.Contains(b, `{"field":"user","values":[{"key":"root","count":2},{"key":"deploy","count":1}]}`) {
		t.Errorf("summary: %s", b)
	}
	if code, _ := an.do("POST", "/api/v1/searches", `{"name":"x","query":"("}`); code != 400 {
		t.Errorf("broken query was saved: %d", code)
	}
	if code, _ := an.do("POST", "/api/v1/searches", `{"name":"Root failures","query":"user:root outcome:failure"}`); code != 201 {
		t.Errorf("save: %d", code)
	}
	if _, b := e.as("viewer").do("GET", "/api/v1/searches", ""); !strings.Contains(b, "Root failures") {
		t.Errorf("searches: %s", b)
	}
	if code, _ := an.do("DELETE", "/api/v1/searches/1", ""); code != 200 {
		t.Errorf("delete: %d", code)
	}
}

func jsonText(s string) string { b, _ := json.Marshal(s); return string(b) }

func TestRulesFromTheBrowser(t *testing.T) {
	t.Parallel()
	e := setup(t)
	ad := e.as("admin")
	rule := "title: Root failure\nid: mine\nlevel: critical\nlogsource: {service: sshd}\ndetection: {s: {user: root}, condition: s} # keep me\n"
	if code, b := ad.do("POST", "/api/v1/rules", `{"rule":`+jsonText(rule)+`}`); code != 200 {
		t.Fatalf("create: %d %s", code, b)
	}
	for name, bad := range map[string]string{
		"duplicate":     `{"rule":` + jsonText(rule) + `}`,
		"shipped id":    `{"rule":` + jsonText(strings.Replace(rule, "mine", "r", 1)) + `}`,
		"changed id":    `{"id":"mine","rule":` + jsonText(strings.Replace(rule, "mine", "other", 1)) + `}`,
		"two documents": `{"id":"mine","rule":` + jsonText(rule+"---\n"+rule) + `}`,
		"empty":         `{"rule":""}`,
	} {
		if code, b := ad.do("POST", "/api/v1/rules", bad); code != 422 {
			t.Errorf("%s: %d %s", name, code, b)
		}
	}
	e.attack("root")
	alerts := func() string { _, b := ad.do("GET", "/api/v1/alerts", ""); return b }
	if b := alerts(); !strings.Contains(b, "Root failure") || !strings.Contains(b, "SSH failure") {
		t.Errorf("new rule is not in effect: %s", b)
	}
	if _, b := ad.do("GET", "/api/v1/rules/mine", ""); !strings.Contains(b, "# keep me") {
		t.Errorf("text changed: %s", b)
	}

	counting := "title: Many failures\nid: many\nlevel: high\ncorrelation: {type: event_count, rules: [mine], group-by: [src_ip], timespan: 5m, condition: {gte: 1}, generate: true}\n"
	if _, b := ad.do("POST", "/api/v1/rules/test", `{"rule":`+jsonText(counting)+`}`); !strings.Contains(b, `"matched":1`) || !strings.Contains(b, `"correlation":true`) {
		t.Errorf("correlation test: %s", b)
	}
	if code, b := ad.do("POST", "/api/v1/rules", `{"rule":`+jsonText(counting)+`}`); code != 200 {
		t.Errorf("correlation: %d %s", code, b)
	}
	if code, b := ad.do("DELETE", "/api/v1/rules/mine", ""); code != 422 {
		t.Errorf("a rule in use was deleted: %d %s", code, b)
	}

	if code, _ := ad.do("PUT", "/api/v1/rules/r/enabled", `{"enabled":false}`); code != 200 {
		t.Errorf("disable: %d", code)
	}
	e.attack("alice")
	if b := alerts(); strings.Contains(b, "alice") {
		t.Errorf("disabled rule still alerts: %s", b)
	}
	_, b := ad.do("GET", "/api/v1/rules", "")
	for _, r := range decode[struct{ Rules []ruleInfo }](t, b).Rules {
		if want := r.ID != "r"; r.Enabled != want || r.ID == "r" && (r.DisabledBy != "admin" || r.Hits != 1 || r.Custom) || r.ID == "mine" && !r.Custom {
			t.Errorf("rule = %+v", r)
		}
	}
	if code, _ := ad.do("PUT", "/api/v1/rules/none/enabled", `{"enabled":false}`); code != 404 {
		t.Errorf("unknown rule: %d", code)
	}
	for _, id := range []string{"many", "mine"} {
		if code, b := ad.do("DELETE", "/api/v1/rules/"+id, ""); code != 200 {
			t.Errorf("delete %s: %d %s", id, code, b)
		}
	}
	if code, _ := ad.do("DELETE", "/api/v1/rules/r", ""); code != 404 {
		t.Errorf("a shipped rule was deleted: %d", code)
	}
}
