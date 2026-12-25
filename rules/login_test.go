package rules_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"yamori/internal/detect"
	"yamori/internal/parse"
	"yamori/internal/sigma"
	"yamori/rules"
)

func TestWebLogins(t *testing.T) {
	t.Parallel()
	e, err := sigma.LoadFS(rules.Files)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	app := func(i int, outcome, user, ip string) string {
		return fmt.Sprintf(`{"logsource":{"product":"app","service":"auth"},"time":%q,"action":"login","outcome":%q,"user":%q,"src_ip":%q,"message":"panel login"}`,
			now.Add(time.Duration(i-600)*time.Second).Format(time.RFC3339), outcome, user, ip)
	}
	web := func(i int, method, path string) string {
		return fmt.Sprintf(`203.0.113.9 - - [%s] "%s %s HTTP/1.1" 200 12 "-" "x"`, now.Add(time.Duration(i-600)*time.Second).Format("02/Jan/2006:15:04:05 -0700"), method, path)
	}
	many := func(n int, line func(int) string) (out []string) {
		for i := range n {
			out = append(out, line(i))
		}
		return out
	}
	guess := func(i int) string { return app(i, "failure", "admin", "203.0.113.9") }
	for name, c := range map[string]struct {
		format string
		lines  []string
		want   []string
	}{
		"guessing":         {"json", many(10, guess), []string{"app_bruteforce"}},
		"a few typos":      {"json", append(many(4, guess), app(20, "success", "admin", "203.0.113.9")), nil},
		"guessed":          {"json", append(many(10, guess), app(20, "success", "admin", "203.0.113.9")), []string{"app_bruteforce", "app_bruteforce_success"}},
		"another got in":   {"json", append(many(10, guess), app(20, "success", "admin", "198.51.100.1")), []string{"app_bruteforce"}},
		"many addresses":   {"json", many(8, func(i int) string { return app(i, "failure", "admin", fmt.Sprintf("203.0.113.%d", i)) }), []string{"app_account_attacked"}},
		"wordpress":        {"nginx", many(30, func(i int) string { return web(i, "POST", "/wp-login.php") }), []string{"web_login_guessing"}},
		"login page shown": {"nginx", many(60, func(i int) string { return web(i, "GET", "/wp-login.php") }), nil},
		"other forms":      {"nginx", many(60, func(i int) string { return web(i, "POST", "/api/save") }), nil},
	} {
		d, got := detect.New(e), []string(nil)
		for _, l := range c.lines {
			ev, err := parse.Line(c.format, l, now)
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range d.Process(ev) {
				i := slices.IndexFunc(e.Correlations, func(x *sigma.Correlation) bool { return x.ID == a.RuleID })
				if i < 0 {
					t.Errorf("%s: %s fired", name, a.Title)
				} else if n := e.Correlations[i].Name; !slices.Contains(got, n) {
					got = append(got, n)
				}
			}
		}
		if slices.Sort(got); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
}
