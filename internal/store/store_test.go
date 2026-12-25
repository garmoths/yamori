package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yamori/internal/detect"
	"yamori/internal/event"
	"yamori/internal/query"
)

var (
	ctx = context.Background()
	t0  = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "data dir?#%20")) // odd path must survive URL building
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func seed(t *testing.T, s *Store) {
	t.Helper()
	mk := func(id, host, msg string, f map[string]any) *event.Event {
		return &event.Event{ID: id, Time: t0, Received: t0, Host: host, Message: msg, Fields: f, Source: event.LogSource{Product: "linux"}}
	}
	err := s.Save(ctx, []*event.Event{
		mk("1", "web1", "login failed 100%", map[string]any{"user": "root", "src_ip": "10.0.0.1", "ok": false, "n": int64(500)}),
		mk("2", "web2", "login fine", map[string]any{"user": "Bob", "src_ip": "10.0.0.2", "ok": true, "n": int64(200), "a.b": "x"}),
		mk("3", "db1", "it's a \"quote\"", map[string]any{"big": int64(9007199254740993), "n": "900"}),
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
}

func find(t *testing.T, s *Store, q string) string {
	t.Helper()
	f, err := query.Compile(q)
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	evs, _, err := s.Events(ctx, Search{Filter: f, From: t0.Add(-time.Hour), To: t0.Add(time.Hour), Limit: 10})
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	out := ""
	for i := len(evs) - 1; i >= 0; i-- {
		out += evs[i].ID
	}
	return out
}

func TestQueryLanguage(t *testing.T) {
	s := open(t)
	seed(t, s)
	for q, want := range map[string]string{
		"": "123", "user:ROOT": "1", "user:b*": "2", "-user:root": "23", "NOT user:*": "3",
		"host:web1 OR host:db1": "13", "(host:web1 OR host:web2) ok:true": "2", "ok:false": "1",
		"n>=500": "1", "n<500": "2", "n:900": "3", "a.b:x": "2", "login": "12", `"100%"`: "1", "100_": "",
		`"it's"`: "3", "login -fine": "1", "big:9007199254740993": "3", "-(user:root OR user:bob)": "3",
		"product:LINUX host:web*": "12",
		// Injection attempts are plain text.
		`user:"' OR 1=1 --"`: "", `"'; DROP TABLE events; --"`: "",
	} {
		if got := find(t, s, q); got != want {
			t.Errorf("%q found %q, want %q", q, got, want)
		}
	}
	for _, q := range []string{"(a", "a)", "user:", "n>abc", `"open`, "OR a", "a OR", "NOT", "host>5", "a AND AND b"} {
		if _, err := query.Compile(q); err == nil {
			t.Errorf("%q accepted", q)
		}
	}
}

func FuzzQuery(f *testing.F) {
	for _, s := range []string{`a:b OR -c>=1 ("x\"y" AND d:*)`, `user:' --`, `f."x:1`, `NOT NOT a`} {
		f.Add(s)
	}
	dir := f.TempDir()
	s, err := Open(dir)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, q string) {
		c, err := query.Compile(q)
		if err != nil {
			return
		}
		// Whatever compiles must be valid SQL with a matching number of arguments.
		if _, _, err := s.Events(ctx, Search{Filter: c, From: t0, To: t0.Add(1), Limit: 1}); err != nil {
			t.Fatalf("%q -> %s: %v", q, c.SQL, err)
		}
	})
}

func TestPaginationVisitsEachEventOnce(t *testing.T) {
	s := open(t)
	var evs []*event.Event
	for i := range 25 { // many share a timestamp, which a time-only cursor would skip
		evs = append(evs, &event.Event{ID: fmt.Sprint(i), Time: t0.Add(time.Duration(i/10) * time.Second), Fields: map[string]any{}})
	}
	if err := s.Save(ctx, evs, nil, nil); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	cur := ""
	for range 10 {
		page, next, err := s.Events(ctx, Search{Filter: query.Filter{SQL: "1"}, From: t0, To: t0.Add(time.Hour), Cursor: cur, Limit: 7})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range page {
			if seen[e.ID] {
				t.Fatalf("event %s returned twice", e.ID)
			}
			seen[e.ID] = true
		}
		if cur = next; cur == "" {
			break
		}
	}
	if len(seen) != 25 {
		t.Errorf("saw %d of 25 events", len(seen))
	}
}

func TestAlertUpdateKeepsTriage(t *testing.T) {
	s := open(t)
	a := detect.Alert{ID: "a", RuleID: "r", Title: "T", Level: "high", Kind: "rule", Tags: []string{"attack.t1110.001", "attack.credential_access"},
		Entity: map[string]string{"src_ip": "1.1.1.1"}, FirstSeen: t0, LastSeen: t0, Count: 1, EventIDs: []string{"1"}}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.Save(ctx, nil, []detect.Alert{a}, nil))
	must(s.UpdateAlerts(ctx, []string{"a"}, Change{Status: new("investigating"), Assignee: new("eve"), Comment: "looking"}, "eve"))
	a.Count = 9
	must(s.Save(ctx, nil, []detect.Alert{a}, nil))
	got, err := s.Alert(ctx, "a")
	must(err)
	if got.Count != 9 || got.Status != "investigating" || got.Assignee != "eve" {
		t.Errorf("got %+v", got)
	}
	if err := s.UpdateAlerts(ctx, []string{"a", "nope"}, Change{Status: new("open")}, "eve"); err != ErrNotFound {
		t.Errorf("err = %v", err)
	}
	if got, _ := s.Alert(ctx, "a"); got.Status != "investigating" {
		t.Error("a failed bulk change was applied in part")
	}
	must(s.UpdateAlerts(ctx, []string{"a"}, Change{Status: new("investigating")}, "eve")) // no change, no history
	h, err := s.History(ctx, []string{"a"})
	must(err)
	if len(h) != 3 || h[0].Kind != "status" || h[1].Kind != "assign" || h[2].Text != "looking" || h[2].Actor != "eve" {
		t.Errorf("history = %+v", h)
	}
	st, err := s.Stats(ctx, t0.Add(-time.Hour), t0.Add(time.Hour), 4)
	must(err)
	if len(st.Techniques) != 1 || st.Techniques[0].Key != "T1110.001" || st.AlertBins[2] != 1 || st.Open[0].Count != 1 {
		t.Errorf("stats = %+v", st)
	}
}

func TestPurge(t *testing.T) {
	s := open(t)
	seed(t, s)
	if n, err := s.Purge(ctx, t0.Add(time.Second)); n != 3 || err != nil {
		t.Errorf("purged %d, %v", n, err)
	}
}

// What an alert is about can still be read when the other events of that time are gone.
func TestEvidenceOutlivesEvents(t *testing.T) {
	t.Parallel()
	s := open(t)
	old := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	put := func(id string, size int) {
		t.Helper()
		var evs []*event.Event
		for i := range 5 {
			evs = append(evs, &event.Event{ID: fmt.Sprint(id, i), Time: old.Add(time.Duration(i) * time.Second), Received: old, Host: "h", Message: strings.Repeat("x", size), Fields: map[string]any{"n": int64(i)}})
		}
		if err := s.Save(ctx, evs, []detect.Alert{{ID: id, RuleID: "r", Title: "t", Level: "low", FirstSeen: old, LastSeen: old, EventIDs: []string{id + "1", id + "3"}}}, nil); err != nil {
			t.Fatal(err)
		}
	}
	left := func(id string) int {
		t.Helper()
		evs, err := s.EventsByID(ctx, []string{id + "0", id + "1", id + "2", id + "3"})
		if err != nil {
			t.Fatal(err)
		}
		return len(evs)
	}
	put("a", 10)
	if n, err := s.Purge(ctx, time.Now()); n != 5 || err != nil {
		t.Fatalf("purged %d, %v", n, err)
	}
	put("b", 10) // the numbers of the deleted rows are used again
	if n, err := s.Shrink(ctx, 40_000); n != 5 || err != nil {
		t.Fatalf("shrunk %d, %v", n, err)
	}
	if left("b") != 2 {
		t.Errorf("evidence left: %d of the second alert, want 2", left("b"))
	}
	if _, err := s.Purge(ctx, time.Now()); err != nil || left("a") != 2 {
		t.Errorf("evidence left: %d of the first alert, want 2, %v", left("a"), err)
	}
	if evs, _, err := s.Events(ctx, Search{Filter: query.Filter{SQL: "1"}, From: old, To: time.Now(), Limit: 10}); err != nil || len(evs) != 0 {
		t.Errorf("%d events are still found, %v", len(evs), err)
	}
	// It goes with the alert.
	done := "resolved"
	if err := s.UpdateAlerts(ctx, []string{"a"}, Change{Status: &done}, "x"); err != nil {
		t.Fatal(err)
	}
	if err := s.PurgeAlerts(ctx, time.Now()); err != nil || left("a") != 0 || left("b") != 2 {
		t.Errorf("after deleting the alert: %d and %d, %v", left("a"), left("b"), err)
	}
	// Large evidence cannot fill the space.
	put("c", 200_000)
	if _, err := s.Shrink(ctx, 1_000_000); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Purge(ctx, time.Now()); err != nil || left("c") != 2 {
		t.Fatalf("large evidence: %d, %v", left("c"), err)
	}
	if _, err := s.Shrink(ctx, 300_000); err != nil || left("c") != 0 {
		t.Errorf("evidence over a quarter of the limit: %d left, %v", left("c"), err)
	}
}

func TestAuditDetectsTampering(t *testing.T) {
	for name, stmt := range map[string]string{
		"edit":    `UPDATE audit SET actor='someone' WHERE seq=2`,
		"delete":  `DELETE FROM audit WHERE seq=2`,
		"reorder": `UPDATE audit SET seq = CASE seq WHEN 2 THEN -3 ELSE -2 END WHERE seq IN (2,3); UPDATE audit SET seq=-seq WHERE seq<0`,
		"shift":   `UPDATE audit SET actor='adminx', action='login' WHERE seq=2`,
	} {
		s := open(t)
		for range 4 {
			if err := s.Audit(ctx, "admin", "xlogin", "t", "d", "::1"); err != nil {
				t.Fatal(err)
			}
		}
		if n, _, err := s.VerifyAudit(ctx); n != 4 || err != nil {
			t.Fatalf("clean chain: %d %v", n, err)
		}
		if _, err := s.w.Exec(stmt); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.VerifyAudit(ctx); err == nil {
			t.Errorf("%s went unnoticed", name)
		}
	}
}

func TestFilesArePrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	seed(t, s)
	defer s.Close()
	files, _ := os.ReadDir(dir)
	for _, f := range files {
		if i, _ := f.Info(); i.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s has mode %v", f.Name(), i.Mode())
		}
	}
}

// A database written before heartbeats existed must open and keep its tokens.
func TestUpgradeFromEarlierVersion(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "yamori.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE tokens (id INTEGER PRIMARY KEY, name TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, created INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
		INSERT INTO tokens(name,hash,created) VALUES('old','h',1);
		CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, password TEXT NOT NULL, role TEXT NOT NULL, disabled INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
		INSERT INTO users(name,password,role,created) VALUES('ayse','p','admin',1);
		CREATE TABLE alerts (id TEXT PRIMARY KEY, rule_id TEXT NOT NULL, title TEXT NOT NULL, level TEXT NOT NULL, kind TEXT NOT NULL, tags TEXT NOT NULL, host TEXT NOT NULL, entity TEXT NOT NULL,
			first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, count INTEGER NOT NULL, event_ids TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', note TEXT NOT NULL DEFAULT '', updated_by TEXT NOT NULL DEFAULT '');
		INSERT INTO alerts VALUES('a1','r','T','high','rule','[]','h','{}',1,2,1,'[]','resolved','was a drill','ayse')`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	for range 2 { // the second time there is nothing to do
		s, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		ts, err := s.Tokens(context.Background())
		if err != nil || len(ts) != 1 || ts[0].Name != "old" || ts[0].Heartbeat != nil {
			t.Errorf("tokens = %+v, %v", ts, err)
		}
		if u, err := s.UserByName(context.Background(), "ayse"); err != nil || u.MFA || u.Password != "p" {
			t.Errorf("user = %+v, %v", u, err)
		}
		if h, err := s.History(ctx, []string{"a1"}); err != nil || len(h) != 1 || h[0].Text != "was a drill" || h[0].Actor != "ayse" {
			t.Errorf("notes = %+v, %v", h, err)
		}
		if a, err := s.Alert(ctx, "a1"); err != nil || a.Status != "resolved" {
			t.Errorf("alert = %+v, %v", a, err)
		}
		s.Close()
	}
}

func TestAuthenticatorSecretIsEncrypted(t *testing.T) {
	t.Parallel()
	s := open(t)
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	for _, n := range []string{"a", "b"} {
		if err := s.AddUser(ctx, n, "p", "admin"); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := s.UserByName(ctx, "a")
	if err := s.SetMFA(ctx, a.ID, secret, 7, ""); err != nil {
		t.Fatal(err)
	}
	a, _ = s.UserByName(ctx, "a")
	if got, err := s.MFASecret(a); err != nil || got != secret || !a.MFA || a.totp == "" || strings.Contains(a.totp, secret) {
		t.Errorf("secret %q, stored %q, %v", got, a.totp, err)
	}
	// Someone who can write to the database cannot give one user another user's secret.
	b, _ := s.UserByName(ctx, "b")
	b.totp = a.totp
	if _, err := s.MFASecret(b); err == nil {
		t.Error("a secret works for another user")
	}
	for _, c := range []struct {
		step int64
		want bool
	}{{7, false}, {6, false}, {8, true}, {8, false}, {9, true}} {
		if ok, err := s.UseMFAStep(ctx, a.ID, c.step); err != nil || ok != c.want {
			t.Errorf("step %d: %v %v", c.step, ok, err)
		}
	}
}

func TestBackupIsUsable(t *testing.T) {
	t.Parallel()
	data, to := t.TempDir(), filepath.Join(t.TempDir(), "copy")
	s, err := Open(data)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close() // the server keeps running during the backup
	seed(t, s)
	if err := s.Audit(ctx, "a", "b", "c", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := Backup(ctx, data, to); err != nil {
		t.Fatal(err)
	}
	if err := Backup(ctx, data, to); err == nil {
		t.Error("an existing backup was overwritten")
	}
	b, err := Open(to)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if got := find(t, b, ""); got != "123" {
		t.Errorf("events = %s", got)
	}
	if n, _, err := b.VerifyAudit(ctx); n != 1 || err != nil {
		t.Errorf("audit: %d, %v", n, err)
	}
	if hs, err := b.Hosts(ctx); err != nil || len(hs) != 3 || hs[0].Events != 1 || hs[0].Product != "linux" {
		t.Errorf("hosts = %+v, %v", hs, err)
	}
}

func TestResolvedAlertsExpire(t *testing.T) {
	t.Parallel()
	s := open(t)
	for _, id := range []string{"open", "done"} {
		if err := s.Save(ctx, nil, []detect.Alert{{ID: id, FirstSeen: t0, LastSeen: t0}}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.UpdateAlerts(ctx, []string{"done"}, Change{Status: new("resolved"), Comment: "x"}, "a"); err != nil {
		t.Fatal(err)
	}
	if err := s.PurgeAlerts(ctx, t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	as, err := s.Alerts(ctx, AlertQuery{Limit: 10})
	if err != nil || len(as) != 1 || as[0].ID != "open" {
		t.Errorf("alerts = %+v, %v", as, err)
	}
	if h, _ := s.History(ctx, []string{"done"}); len(h) != 0 {
		t.Error("history outlived its alert")
	}
}

func TestShrink(t *testing.T) {
	t.Parallel()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, now := context.Background(), time.Now().UTC().Truncate(time.Second)
	var evs []*event.Event
	for i := range 20_000 { // newest first, so that the order of arrival does not help
		evs = append(evs, &event.Event{ID: event.NewID(), Time: now.Add(-time.Duration(i) * time.Second), Received: now, Message: strings.Repeat("x", 300), Fields: map[string]any{"n": i}})
	}
	if err := s.Save(ctx, evs, []detect.Alert{{ID: "a", RuleID: "r", Title: "t", Level: "low", FirstSeen: now, LastSeen: now}}, nil); err != nil {
		t.Fatal(err)
	}
	before, oldest, err := s.Usage(ctx)
	if err != nil || !oldest.Equal(now.Add(-19_999*time.Second)) {
		t.Fatalf("%v %v", oldest, err)
	}
	if n, err := s.Shrink(ctx, before); n != 0 || err != nil {
		t.Errorf("deleted %d although there is room: %v", n, err)
	}
	n, err := s.Shrink(ctx, before/2)
	after, first, _ := s.Usage(ctx)
	if err != nil || n == 0 || n == 20_000 || after > before/20*9 {
		t.Errorf("deleted %d, %d of %d bytes left, %v", n, after, before, err)
	}
	if want := now.Add(-time.Duration(20_000-n-1) * time.Second); !first.Equal(want) {
		t.Errorf("the oldest event is from %v, want %v", first, want)
	}
	// Alerts stay, and a limit that cannot be reached ends the loop.
	if n, err := s.Shrink(ctx, 1); err != nil || n == 0 {
		t.Errorf("%d %v", n, err)
	}
	if as, err := s.Alerts(ctx, AlertQuery{Limit: 5}); err != nil || len(as) != 1 {
		t.Errorf("%d alerts left, %v", len(as), err)
	}
}

// One noisy rule must not push the critical alert out of a short list.
func TestAlertsFoldedAndUrgent(t *testing.T) {
	t.Parallel()
	s := open(t)
	var as []detect.Alert
	add := func(rule, level string, n int) {
		for i := range n {
			at := t0.Add(time.Duration(len(as)) * time.Minute)
			as = append(as, detect.Alert{ID: fmt.Sprint(rule, i), RuleID: rule, Title: rule, Level: level, FirstSeen: at, LastSeen: at, Count: 1})
		}
	}
	add("breakin", "critical", 1)
	add("odd", "medium", 3)
	add("noise", "high", 500)
	if err := s.Save(ctx, nil, as, nil); err != nil {
		t.Fatal(err)
	}
	list := func(q AlertQuery) (out []string) {
		got, err := s.Alerts(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range got {
			out = append(out, fmt.Sprint(a.ID, "/", a.Similar))
		}
		return out
	}
	for _, c := range []struct {
		q    AlertQuery
		want string
	}{
		{AlertQuery{Limit: 2}, "[noise499/0 noise498/0]"},
		{AlertQuery{Limit: 2, Urgent: true}, "[breakin0/0 noise499/0]"},
		{AlertQuery{Limit: 10, Urgent: true, Fold: true}, "[breakin0/0 noise499/500 odd2/0 odd1/0 odd0/0]"},
		{AlertQuery{Limit: 10, Fold: true, Status: "active", Text: "odd"}, "[odd2/0 odd1/0 odd0/0]"},
		{AlertQuery{Limit: 10, Fold: true, Status: "resolved"}, "[]"},
	} {
		if got := fmt.Sprint(list(c.q)); got != c.want {
			t.Errorf("%+v: %s, want %s", c.q, got, c.want)
		}
	}
}

// What is visible in an event can be searched by copying it.
func TestSearchForVisibleText(t *testing.T) {
	s := open(t)
	var evs []*event.Event
	for i, f := range []map[string]any{{"cmd": `C:\Windows\cmd.exe /c "dir & more"`}, {"uri": "/?q=<script>"}, {"ips": []any{"10.0.0.1", "10.0.0.20"}, "ports": []any{int64(80), int64(443)}},
		{"ips": []any{"110.0.0.10"}, "ref": "https://example.com/a"}} {
		evs = append(evs, &event.Event{ID: fmt.Sprint(i + 1), Time: t0.Add(time.Duration(i) * time.Millisecond), Received: t0, Message: "m", Fields: f})
	}
	if err := s.Save(ctx, evs, nil, nil); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]string{
		`C:\Windows`: "1", `"C:\\Windows"`: "1", `"dir & more"`: "1", `"\"dir"`: "1", `<script>`: "2", `cmd:c:\windows*`: "1", `https://example.com/a`: "4", `ref:https://example.com/a`: "4",
		"ips:10.0.0.1": "3", "ips:10.0.0.*": "3", "ips:*0.0.1*": "34", "-ips:10.0.0.1 ips:*": "4", "ports:443": "3", "ips:10.0.0.2": "", `C:\Linux`: "",
	} {
		if got := find(t, s, q); got != want {
			t.Errorf("%s found %q, want %q", q, got, want)
		}
	}
}

// Machines disappear from the list together with their last event.
func TestMachinesWithoutEventsAreForgotten(t *testing.T) {
	s := open(t)
	for i, at := range []time.Time{t0, t0.Add(48 * time.Hour)} {
		if err := s.Save(ctx, []*event.Event{{ID: fmt.Sprint(i), Time: at, Received: at, Host: fmt.Sprint("h", i), Fields: map[string]any{}}}, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Purge(ctx, t0.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if hs, err := s.Hosts(ctx); err != nil || len(hs) != 1 || hs[0].Name != "h1" {
		t.Errorf("%+v %v", hs, err)
	}
}
