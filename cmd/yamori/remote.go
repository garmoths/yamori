package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"yamori/internal/client"
	"yamori/internal/console"
	"yamori/internal/event"
	"yamori/internal/store"
)

func untilStopped() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func ask(question, def string) (string, error) {
	fmt.Fprint(os.Stderr, question)
	s, err := bufio.NewReader(oneByte{os.Stdin}).ReadString('\n')
	if err != nil {
		return "", err
	}
	return cmp.Or(strings.TrimSpace(s), def), nil
}

func yes(answer string) bool {
	return slices.Contains([]string{"y", "yes", "e", "evet"}, strings.ToLower(answer))
}

// oneByte keeps a buffered reader from swallowing input meant for the next question.
type oneByte struct{ f *os.File }

func (o oneByte) Read(p []byte) (int, error) { return o.f.Read(p[:min(1, len(p))]) }

var notInName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func hostName() string {
	name, _ := os.Hostname()
	name = strings.Trim(notInName.ReplaceAllString(name, "-"), "-")
	return cmp.Or(name[:min(len(name), 40)], "machine")
}

// say prints a sentence in the language of the terminal.
func say(format string, args ...any) {
	fmt.Printf(console.NewPrinter(os.Stdout).T(format)+"\n", args...)
}

func tr(s string) string { return console.NewPrinter(os.Stdout).T(s) }

// connect signs in once and keeps a key, so that the password is never stored.
func connect(args []string) error {
	f := flag.NewFlagSet("connect", flag.ContinueOnError)
	pin := f.String("pin", "", "expected key of the server, sha256//...")
	keyFile := f.String("key-file", "", "use the API key in this file instead of signing in")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 1 {
		return errors.New("name the server: yamori connect https://siem.example.com:8787")
	}
	address, err := client.Address(f.Arg(0))
	if err != nil {
		return err
	}
	ctx, stop := untilStopped()
	defer stop()
	if *pin == "" {
		found, known, err := client.Pin(ctx, address)
		if err != nil {
			return fmt.Errorf("the server does not answer: %w", err)
		}
		if !known {
			fmt.Fprintf(os.Stderr, "%s\n\n  %s\n\n", tr("This server made its own certificate. Compare its key with the one on the Connections page:"), found)
			if !term.IsTerminal(int(os.Stdin.Fd())) {
				return errors.New("the key is not known, name it with -pin")
			}
			if a, err := ask(tr("Trust this server? [y/N] "), "n"); err != nil || !yes(a) {
				return errors.Join(errors.New("not connected"), err)
			}
			*pin = found
		}
	}
	c := client.New(client.Profile{URL: address, Pin: *pin})
	var me struct{ Name, Role string }
	if *keyFile != "" {
		b, err := os.ReadFile(*keyFile)
		if err != nil {
			return err
		}
		c.Key = strings.TrimSpace(string(b))
		if err := c.Do(ctx, "GET", "/me", nil, &me); err != nil {
			return err
		}
	} else {
		name, err := ask(tr("Name")+": ", "")
		if err != nil {
			return err
		}
		pw, err := readPassword()
		if err != nil {
			return err
		}
		login := map[string]string{"name": name, "password": pw, "code": ""}
		err = c.Do(ctx, "POST", "/login", login, &me)
		if e := (*client.Error)(nil); errors.As(err, &e) && e.MFA {
			if login["code"], err = ask(tr("Code from your authenticator app: "), ""); err != nil {
				return err
			}
			err = c.Do(ctx, "POST", "/login", login, &me)
		}
		if err != nil {
			return err
		}
		role := me.Role
		if role == "admin" { // keys never administer
			role = "analyst"
		}
		var made struct{ Key string }
		err = c.Do(ctx, "POST", "/keys", map[string]any{"name": "terminal-" + hostName(), "role": role, "days": 90}, &made)
		err = errors.Join(err, c.Do(ctx, "POST", "/logout", nil, nil))
		if err != nil {
			return err
		}
		c.Key = made.Key
	}
	path, err := c.Save()
	if err != nil {
		return err
	}
	say("Connected to %s as %s. The key is in %s and can be deleted on the Connections page.\nTry: yamori top", c.Name(), console.Clean(me.Name), path)
	return nil
}

func disconnect([]string) error {
	p, err := client.Load()
	if err != nil {
		return err
	}
	ctx, stop := untilStopped()
	defer stop()
	// The key is deleted on the server first. If that fails, it is still forgotten here.
	gone := client.New(p).Do(ctx, "DELETE", "/key", nil, nil)
	if err := client.Forget(); err != nil {
		return err
	}
	if gone != nil {
		return fmt.Errorf("disconnected, but the key is still valid on the server, delete it there: %w", gone)
	}
	say("Disconnected. The key was deleted.")
	return nil
}

// remote is what the commands for a connected server share.
func remote(f *flag.FlagSet, args []string) (*client.Client, console.Printer, error) {
	p := console.NewPrinter(os.Stdout)
	if err := f.Parse(args); err != nil {
		return nil, p, err
	}
	profile, err := client.Load()
	if err != nil {
		return nil, p, err
	}
	return client.New(profile), p, nil
}

func printJSON(v any) error {
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	return e.Encode(v)
}

func terminalWidth() int {
	w, _, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil {
		return 0
	}
	return w
}

// status ends with 3 while a critical alert is open, so monitoring can use it.
func status(args []string) error {
	f := flag.NewFlagSet("status", flag.ContinueOnError)
	asJSON := f.Bool("json", false, "write JSON")
	c, p, err := remote(f, args)
	if err != nil {
		return err
	}
	ctx, stop := untilStopped()
	defer stop()
	var raw json.RawMessage
	if err := c.Do(ctx, "GET", "/status", nil, &raw); err != nil {
		return err
	}
	var st struct {
		State   string
		Open    map[string]int
		Events  int `json:"events_24h"`
		Sources struct{ Sending, Silent int }
		Urgent  []struct {
			Title, Level string
			Time         time.Time
		}
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	if *asJSON {
		if err := printJSON(raw); err != nil {
			return err
		}
	} else {
		var open []string
		for _, l := range []string{"critical", "high", "medium", "low"} {
			if st.Open[l] > 0 {
				open = append(open, fmt.Sprintf("%d %s", st.Open[l], strings.ToLower(p.T(strings.ToUpper(l[:1])+l[1:]))))
			}
		}
		row := func(name, v string) { fmt.Printf("%s  %s\n", console.Fit(p.T(name), 22), v) }
		row("Open alerts", cmp.Or(strings.Join(open, ", "), "0"))
		sources := fmt.Sprint(st.Sources.Sending)
		if st.Sources.Silent > 0 {
			sources += p.Paint(fmt.Sprintf(", %d %s", st.Sources.Silent, p.T("silent")), console.Bad)
		}
		row("Servers sending logs", sources)
		row("Events in 24 hours", fmt.Sprint(st.Events))
		for i, a := range st.Urgent {
			if i == 0 {
				fmt.Println()
			}
			fmt.Println(console.Fit(console.Clock(a.Time), 11), p.Level(a.Level), console.Clean(p.T(a.Title)))
		}
	}
	if st.State == "critical" {
		return errFound
	}
	return nil
}

func listAlerts(args []string) error {
	f := flag.NewFlagSet("alerts", flag.ContinueOnError)
	level := levelFlag(f, "low")
	state := f.String("status", "active", "active, open, investigating, resolved, false_positive or all")
	text := f.String("find", "", "part of the title, an address or an account")
	n := f.Int("n", 50, "how many to show")
	asJSON := f.Bool("json", false, "write one JSON object per alert")
	c, p, err := remote(f, args)
	if err != nil {
		return err
	}
	least, err := level()
	if err != nil {
		return err
	}
	if *state != "active" && *state != "all" && !slices.Contains(store.AlertStatuses, *state) {
		return errors.New("unknown -status")
	}
	ctx, stop := untilStopped()
	defer stop()
	q := url.Values{"q": {*text}}
	if *state != "all" {
		q.Set("status", *state)
	}
	as, err := c.All(ctx, q, least)
	if err != nil {
		return err
	}
	as = as[:min(len(as), max(*n, 0))]
	if *asJSON {
		e := json.NewEncoder(os.Stdout)
		for _, a := range as {
			if err := e.Encode(a); err != nil {
				return err
			}
		}
		return nil
	}
	if len(as) == 0 {
		fmt.Println(p.T("No alerts."))
	}
	width := terminalWidth()
	for _, a := range slices.Backward(as) { // the newest ends up next to the prompt
		fmt.Println(p.Paint(a.ID[:min(8, len(a.ID))], console.Dim), p.Alert(a.Alert, max(width-9, 0)))
	}
	return nil
}

// find resolves the first characters of an alert's ID.
func find(ctx context.Context, c *client.Client, prefix string) (string, error) {
	if len(prefix) < 4 {
		return "", errors.New("name at least 4 characters of the alert")
	}
	as, err := c.All(ctx, url.Values{}, 0)
	if err != nil {
		return "", err
	}
	id := ""
	for _, a := range as {
		if strings.HasPrefix(a.ID, strings.ToLower(prefix)) {
			if id != "" {
				return "", errors.New(prefix + " fits several alerts, name more characters")
			}
			id = a.ID
		}
	}
	if id == "" {
		id = prefix // an older alert, if the whole ID was given
	}
	return id, nil
}

func showAlert(args []string) error {
	f := flag.NewFlagSet("show", flag.ContinueOnError)
	asJSON := f.Bool("json", false, "write JSON")
	c, p, err := remote(f, args)
	if err != nil {
		return err
	}
	if f.NArg() != 1 {
		return errors.New("name the alert: yamori show 3fa9c1d2")
	}
	ctx, stop := untilStopped()
	defer stop()
	id, err := find(ctx, c, f.Arg(0))
	if err != nil {
		return err
	}
	d, err := c.Detail(ctx, id)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(d)
	}
	for _, l := range p.Detail(d, cmp.Or(terminalWidth(), 100)) {
		fmt.Println(l)
	}
	return nil
}

func closeAlerts(args []string) error {
	f := flag.NewFlagSet("close", flag.ContinueOnError)
	wrong := f.Bool("false-alarm", false, "it was harmless")
	note := f.String("note", "", "what you found")
	c, p, err := remote(f, args)
	if err != nil {
		return err
	}
	if f.NArg() == 0 {
		return errors.New("name the alerts: yamori close 3fa9c1d2")
	}
	ctx, stop := untilStopped()
	defer stop()
	state, word := "resolved", "resolved"
	if *wrong {
		state, word = "false_positive", "false alarm"
	}
	for _, prefix := range f.Args() {
		id, err := find(ctx, c, prefix)
		if err != nil {
			return err
		}
		if err := c.Do(ctx, "PATCH", "/alerts", map[string]any{"ids": []string{id}, "status": state, "comment": *note}, nil); err != nil {
			return err
		}
		fmt.Printf(p.T("Alert %s: %s")+"\n", prefix, p.T(word))
	}
	return nil
}

func search(args []string) error {
	f := flag.NewFlagSet("search", flag.ContinueOnError)
	since := f.Duration("since", 24*time.Hour, "how far to look back")
	n := f.Int("n", 50, "how many events to show, up to 500")
	asJSON := f.Bool("json", false, "write one JSON object per event")
	c, p, err := remote(f, args)
	if err != nil {
		return err
	}
	ctx, stop := untilStopped()
	defer stop()
	q := url.Values{"q": {strings.Join(f.Args(), " ")}, "from": {time.Now().Add(-*since).UTC().Format(time.RFC3339)}, "limit": {fmt.Sprint(*n)}}
	var out struct{ Events []*event.Event }
	if err := c.Do(ctx, "GET", "/events?"+q.Encode(), nil, &out); err != nil {
		return err
	}
	if len(out.Events) == 0 && !*asJSON {
		fmt.Println(p.T("No events match."))
	}
	e, width := json.NewEncoder(os.Stdout), terminalWidth()
	for _, ev := range slices.Backward(out.Events) {
		if *asJSON {
			if err := e.Encode(ev); err != nil {
				return err
			}
			continue
		}
		line := console.Fit(console.Clock(ev.Time), 11) + "  " + console.Fit(console.Clean(ev.Host), 14) + "  " + console.Clean(console.EventText(ev))
		if width > 0 && console.Width(line) > width {
			line = console.Fit(line, width)
		}
		fmt.Println(line)
	}
	return nil
}
