package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"yamori/internal/auth"
	"yamori/internal/client"
	"yamori/internal/logs"
	"yamori/internal/ruleset"
	"yamori/internal/store"
)

type running struct {
	address, pin, data string
	stop               func()
}

// server runs "yamori serve -tls-auto" until the test ends.
func server(t *testing.T) running {
	t.Helper()
	data := t.TempDir()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- listenUntil(ctx, options{addr: addr, data: data, ownCert: true, downloads: filepath.Join(data, "downloads"), retention: time.Hour, alertRetention: time.Hour, queue: 100})
	}()
	stop := func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	needed, pin, err := waitForServer(context.Background(), "https://"+addr, data)
	if err != nil || !needed {
		t.Fatalf("%v, setup needed: %v", err, needed)
	}
	return running{"https://" + addr, pin, data, stop}
}

func silence(t *testing.T) {
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = null
	t.Cleanup(func() { os.Stdout = old; null.Close() })
}

func TestInstallJoinAndUninstall(t *testing.T) {
	silence(t)
	settle = 0
	s := server(t)
	defer s.stop()
	ctx := context.Background()
	c := client.New(client.Profile{URL: s.address, Pin: s.pin})
	code, err := os.ReadFile(filepath.Join(s.data, setupFile))
	if err != nil {
		t.Fatal(err)
	}
	const pw = "a long test passphrase"
	if err := c.Do(ctx, "POST", "/setup", map[string]string{"code": string(code), "name": "boss", "password": pw}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.data, setupFile)); !errors.Is(err, os.ErrNotExist) {
		t.Error("the setup code is still on disk")
	}

	root := t.TempDir()
	self := filepath.Join(root, "download")
	write(t, self, "program")
	if err := os.MkdirAll(filepath.Join(root, "var/log/nginx"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, "var/log/nginx/access.log"), "")
	var calls []string
	m := machine{root: root, self: self, run: func(name string, args ...string) error {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil
	}}
	inv, err := newInvite(ctx, s.data, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.join(ctx, s.address, s.pin, inv, "web1", nil); err != nil {
		t.Fatal(err)
	}
	if want := []string{"systemctl daemon-reload", "systemctl enable yamori-agent.service", "systemctl restart yamori-agent.service", "systemctl is-active --quiet yamori-agent.service"}; !slices.Equal(calls, want) {
		t.Errorf("%q", calls)
	}
	read := func(p string) string { b, _ := os.ReadFile(filepath.Join(root, p)); return string(b) }
	token := strings.TrimSpace(read(tokenPath))
	if info, err := os.Stat(filepath.Join(root, tokenPath)); err != nil || info.Mode().Perm() != 0o600 || !strings.HasPrefix(token, "ymr_") {
		t.Errorf("token file: %v", err)
	}
	if u := read(units + "yamori-agent.service"); !strings.Contains(u, `"nginx=/var/log/nginx/*access*log"`) || strings.Contains(u, token) || !strings.Contains(u, s.pin) {
		t.Errorf("unit: %s", u)
	}
	if read(program) != "program" {
		t.Error("the program was not installed")
	}
	beat := func(tok string) int {
		req, _ := http.NewRequest("POST", s.address+"/api/v1/heartbeat", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		res, err := client.HTTP(s.pin, time.Second).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if beat(token) != 204 {
		t.Error("the token does not work")
	}
	// The same machine joins again: the old token ends, so no "silent server" alert follows.
	if err := m.join(ctx, s.address, s.pin, inv, "web1", nil); err != nil {
		t.Fatal(err)
	}
	if beat(token) != 401 || beat(strings.TrimSpace(read(tokenPath))) != 204 {
		t.Error("joining again did not replace the token")
	}
	if err := m.join(ctx, s.address, s.pin, inv, "web1", nil); err == nil || beat(strings.TrimSpace(read(tokenPath))) != 204 {
		t.Errorf("a used up code broke the working agent: %v", err)
	}

	// A unit that the administrator changed is kept.
	write(t, filepath.Join(root, units+"yamori.service"), "mine")
	if err := m.unit("yamori.service", "ours"); err != nil || read(units+"yamori.service") != "mine" {
		t.Errorf("%v", err)
	}
	if err := os.MkdirAll(filepath.Join(root, serverData), 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, serverData, "yamori.db"), "data")
	if err := m.uninstall(); err != nil {
		t.Fatal(err)
	}
	if read(program)+read(tokenPath)+read(units+"yamori.service") != "" || read(serverData+"/yamori.db") != "data" {
		t.Error("uninstall left the program or deleted data")
	}
}

func TestAgentUnitQuotes(t *testing.T) {
	u := agentUnit("https://x", "", []logs.Source{{Format: "nginx", Path: `/var/log/a b/%h$HOME".log`}})
	if !strings.Contains(u, `"nginx=/var/log/a b/%%h$$HOME\".log"`) {
		t.Errorf("%s", u)
	}
	if u := agentUnit("https://x", "", []logs.Source{{Format: "journald"}}); strings.Contains(u, "CAP_DAC") || !strings.Contains(u, "systemd-journal") {
		t.Errorf("reading only the journal needs no rights to files: %s", u)
	}
}

// The real script with the real curl. Only the system around it is pretended: the program it
// downloads is a script that writes down how it was called.
func TestInstallScript(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("no curl")
	}
	s := server(t)
	defer s.stop()
	bin, out := t.TempDir(), t.TempDir()
	for name, text := range map[string]string{"id": "echo 0", "systemctl": "true", "uname": `[ "$1" = -m ] && echo x86_64 || echo Linux`} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+text+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(s.data, "downloads"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(s.data, "downloads/yamori-linux-amd64"), "#!/bin/sh\necho \"called: $*\"\n")
	run := func(pin, code string) (string, error) {
		// The command as the interface shows it, without sudo.
		line := strings.Replace(joinCommand(s.address, code, pin), "| sudo ", "| ", 1)
		cmd := exec.Command("/bin/sh", "-c", "set -o pipefail 2>/dev/null; "+line)
		cmd.Env = []string{"PATH=" + bin + ":" + filepath.Dir(curl) + ":/usr/bin:/bin", "YAMORI_BIN_DIR=" + out}
		b, err := cmd.CombinedOutput()
		return string(b), err
	}
	code, err := newInvite(context.Background(), s.data, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := run(s.pin, code); err != nil || !strings.Contains(got, "called: join -pin "+s.pin+" "+s.address+" "+code) {
		t.Errorf("%v: %s", err, got)
	}
	os.Remove(filepath.Join(out, "yamori"))
	if got, _ := run(s.pin, "WRONG"); !strings.Contains(got, "could not be downloaded") || strings.Contains(got, "called") {
		t.Errorf("wrong code: %s", got)
	}
	if got, _ := run("sha256//"+strings.Repeat("A", 43)+"=", code); strings.Contains(got, "called") || strings.Contains(got, "Downloading") {
		t.Errorf("another server was trusted: %s", got)
	}
	if left, _ := os.ReadDir(out); len(left) != 0 {
		t.Errorf("a failed installation left %v", left)
	}
}

// From a log line on one machine to an alert in the terminal of another.
func TestJoinHereAndTerminal(t *testing.T) {
	s := server(t)
	defer s.stop()
	ctx := context.Background()
	st, err := store.Open(s.data)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(st.AddUser(ctx, "ann", auth.HashPassword("a long test passphrase"), "analyst"), st.AddKey(ctx, "term", auth.HashToken("ymk_t"), 1, "analyst", time.Time{})); err != nil {
		t.Fatal(err)
	}
	st.Close()
	inv, err := newInvite(ctx, s.data, 1)
	if err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "auth.log")
	var b strings.Builder
	for range 12 {
		b.WriteString(time.Now().Format(time.RFC3339) + " web1 sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2\n")
	}
	write(t, log, b.String())
	token, err := exchange(ctx, s.address, s.pin, inv, "web1", "")
	if err != nil {
		t.Fatal(err)
	}
	sending, stop := context.WithCancel(ctx)
	sent := make(chan error, 1)
	go func() {
		sent <- deliverUntil(sending, s.address, s.pin, token, t.TempDir(), []logs.Source{{Path: log}})
	}()
	defer func() {
		stop()
		if err := <-sent; err != nil {
			t.Error(err)
		}
	}()

	t.Setenv("YAMORI_URL", s.address)
	t.Setenv("YAMORI_KEY", "ymk_t")
	t.Setenv("YAMORI_PIN", s.pin)
	t.Setenv("YAMORI_LANG", "en")
	c := client.New(client.Profile{URL: s.address, Key: "ymk_t", Pin: s.pin})
	id := ""
	eventually(t, "alert", func() bool {
		as, err := c.List(ctx, url.Values{"status": {"active"}})
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range as {
			if a.Title == "SSH Brute Force" {
				id = a.ID
			}
		}
		return id != ""
	})
	for _, x := range []struct{ want, args string }{
		{id[:8], "alerts"}, {"SSH Brute Force  203.0.113.7", "alerts -level high"}, {`"rule_id"`, "alerts -json"}, {"1 high", "status"}, {`"state": "warning"`, "status -json"},
		{"Failed password for root", "show " + id[:8]}, {"Failed password for root", "search -n 5 root"}, {"No events match.", "search nothinglikethis"},
		{"false alarm", "close -false-alarm -note test " + id[:8]},
	} {
		if out, err := output(t, strings.Fields(x.args)...); err != nil || !strings.Contains(out, x.want) {
			t.Errorf("yamori %s: %v\n%s", x.args, err, out)
		}
	}
	if out, _ := output(t, "alerts"); strings.Contains(out, id[:8]) {
		t.Error("a closed alert is still listed")
	}
	if d, err := c.Detail(ctx, id); err != nil || d.Alert.Status != "false_positive" || d.Description == "" {
		t.Errorf("%+v %v", d.Alert, err)
	}

	// Someone in between has another key.
	t.Setenv("YAMORI_PIN", "sha256//"+strings.Repeat("A", 43)+"=")
	if _, err := output(t, "status"); !errors.Is(err, client.ErrPin) {
		t.Errorf("another key was accepted: %v", err)
	}
	t.Setenv("YAMORI_PIN", "")
	if _, err := output(t, "status"); err == nil {
		t.Error("an unknown certificate was accepted without a key")
	}
	t.Setenv("YAMORI_URL", "http://siem.example.com")
	if _, err := output(t, "status"); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Errorf("a key would have been sent without TLS: %v", err)
	}
}

func TestLiveUpdates(t *testing.T) {
	s := server(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, err := store.Open(s.data)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(st.AddUser(ctx, "ann", auth.HashPassword("a long test passphrase"), "viewer"), st.AddKey(ctx, "term", auth.HashToken("ymk_t"), 1, "viewer", time.Time{})); err != nil {
		t.Fatal(err)
	}
	st.Close()
	c := client.New(client.Profile{URL: s.address, Key: "ymk_t", Pin: s.pin})
	go c.Follow(ctx)
	eventually(t, "connection", c.Online)
	if err := c.SetStatus(ctx, "x", "resolved"); err == nil || !strings.Contains(err.Error(), "role") {
		t.Errorf("a viewer changed an alert: %v", err)
	}
	s.stop()
	eventually(t, "lost connection", func() bool { return !c.Online() })
}

func TestCheckAndOffset(t *testing.T) {
	t.Setenv("YAMORI_LANG", "en")
	dir := t.TempDir()
	quiet, attack := filepath.Join(dir, "a.log"), filepath.Join(dir, "b.log")
	at := func(ago time.Duration) string { return time.Now().Add(-ago).Format("02/Jan/2006:15:04:05 -0700") }
	write(t, quiet, `198.51.100.9 - - [`+at(time.Minute)+`] "GET / HTTP/1.1" 200 12 "-" "x"`+"\n")
	write(t, attack, `198.51.100.9 - - [`+at(time.Minute)+`] "GET /?id=1%27%20UNION%20SELECT%20password%20FROM%20users-- HTTP/1.1" 200 12 "-" "x"`+"\n")
	if out, err := output(t, "check", quiet); err != nil || !strings.Contains(out, "Nothing suspicious") {
		t.Errorf("%v %s", err, out)
	}
	if out, err := output(t, "check", quiet, attack); !errors.Is(err, errFound) || !strings.Contains(out, "SQL Injection Attempt") {
		t.Errorf("%v %s", err, out)
	}
	if out, err := output(t, "check", "-json", attack); !errors.Is(err, errFound) || !json.Valid([]byte(out)) {
		t.Errorf("%v %s", err, out)
	}
	if _, err := output(t, "check", filepath.Join(dir, "a.log"), "-level", "x"); err == nil {
		t.Error("a flag after the files was ignored")
	}

	// A big file is entered near the wanted time, never after it.
	big := filepath.Join(dir, "big.log")
	var b bytes.Buffer
	const lines = 400_000
	for i := range lines {
		b.WriteString(`198.51.100.9 - - [` + at(time.Duration(lines-i)*time.Second) + `] "GET /a/longer/path/to/make/the/file/big HTTP/1.1" 200 12 "-" "x"` + "\n")
	}
	if err := os.WriteFile(big, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	from := offsetOf(big, "nginx", time.Now().Add(-time.Hour))
	exact := int64(b.Len() / lines * (lines - 3600))
	if from <= 0 || from > exact || exact-from > 2<<20 {
		t.Errorf("starts at %d, the hour begins at %d of %d", from, exact, b.Len())
	}
	if b.Bytes()[from-1] != '\n' {
		t.Error("starts inside a line")
	}
}

// Everything the scan reports comes from files, so a directory can stand for a machine.
func TestSurvey(t *testing.T) {
	t.Setenv("YAMORI_LANG", "en")
	root := t.TempDir()
	put := func(p, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(root, p), text)
	}
	put("etc/os-release", "NAME=x\nPRETTY_NAME=\"Debian GNU/Linux 13\"\n")
	put("proc/meminfo", "MemTotal:        2097152 kB\nMemFree: 1 kB\n")
	put("proc/net/tcp", "  sl  local_address rem_address   st\n   0: 00000000:0050 00000000:0000 0A 0\n   1: 0100007F:2253 0100007F:0050 01 0\n")
	put("proc/net/tcp6", "  sl  local_address rem_address   st\n   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 0\n")
	put("run/systemd/journal/socket", "")
	m := machine{root: root}
	if open := m.listening(); !open[80] || !open[22] || open[8787] {
		t.Errorf("%v", open)
	}
	text := func() (s string) {
		for _, f := range m.survey() {
			s += f.name + ": " + f.detail + "\n"
		}
		return s
	}
	if got := text(); !strings.Contains(got, "Debian GNU/Linux 13") || !strings.Contains(got, "2.0 GB RAM") || !strings.Contains(got, "systemd journal") || !strings.Contains(got, "Web server: running, but") {
		t.Errorf("%s", got)
	}
	// The web server says itself where it writes.
	put("etc/nginx/sites-enabled/shop", "server {\n  # access_log /srv/old.log;\n  access_log /srv/shop/visits.log combined;\n}\n")
	put("srv/shop/visits.log", "")
	if got := text(); !strings.Contains(got, "/srv/shop/visits.log") || strings.Contains(got, "old.log") || strings.Contains(got, "Web server: running, but") {
		t.Errorf("%s", got)
	}
}

func TestFirstChoices(t *testing.T) {
	silence(t)
	t.Setenv("YAMORI_LANG", "en")
	s := server(t)
	defer s.stop()
	ctx := context.Background()
	c := client.New(client.Profile{URL: s.address, Pin: s.pin})
	const pw = "a long test passphrase"
	code, _ := os.ReadFile(filepath.Join(s.data, setupFile))
	if err := c.Do(ctx, "POST", "/setup", map[string]string{"code": string(code), "name": "admin", "password": pw}, nil); err != nil {
		t.Fatal(err)
	}
	var posts int
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if posts++; r.URL.Path == "/wrong" {
			w.WriteHeader(404)
		}
	}))
	defer hook.Close()
	old := ruleset.Community
	ruleset.Community.URL = hook.URL + "/wrong" // no rules there, the installation goes on
	defer func() { ruleset.Community = old }()

	var asked []string
	answers := []string{"y", "no address", hook.URL + "/wrong", hook.URL + "/right"}
	q := func(question, def string) (string, error) {
		asked = append(asked, question)
		if len(answers) == 0 {
			return def, nil
		}
		a := answers[0]
		answers = answers[1:]
		return a, nil
	}
	if err := firstChoices(ctx, c, "admin", pw, "", q); err != nil || len(asked) != 4 || posts != 3 {
		t.Errorf("%v, %d questions, %d requests", err, len(asked), posts)
	}
	var state struct{ Webhook, Pack string }
	if err := c.Do(ctx, "POST", "/login", map[string]string{"name": "admin", "password": pw, "code": ""}, nil); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(c.Do(ctx, "GET", "/settings", nil, &state), c.Do(ctx, "GET", "/packs", nil, &state)); err != nil || state.Pack != "basic" || !strings.Contains(hook.URL, state.Webhook) || state.Webhook == "" {
		t.Errorf("%+v %v", state, err)
	}
	// A script answers with flags and is asked nothing.
	if err := firstChoices(ctx, c, "admin", "wrong password", "", nil); err != nil {
		t.Errorf("without questions nothing is needed: %v", err)
	}
	if err := firstChoices(ctx, c, "admin", pw, "basic", nil); err != nil {
		t.Error(err)
	}
}
