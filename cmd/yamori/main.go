// Command yamori is a small SIEM: it collects logs, detects attacks and shows alerts.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"yamori/internal/auth"
	"yamori/internal/enrich"
	"yamori/internal/ruleset"
	"yamori/internal/sigma"
	"yamori/internal/store"
	"yamori/rules"
)

const usage = `Usage: yamori <command> [flags]

Look for attacks on this machine, without a server:
  check          look at the last day of its logs
  watch          keep looking and print attacks as they happen
  top            the same as a full-screen view
  scan           check log files, such as Windows .evtx files

Run a server for many machines:
  install        set up the server as a service (Linux, with sudo)
  invite         print the command that connects another machine
  join           connect this machine to a server
  update         bring an agent to the version of its server
  uninstall      remove the services, keep the data
  demo           try it with simulated traffic

Work with a server from any terminal:
  connect        sign in once and remember the server
  top            all open alerts, live
  status         a short summary, for scripts too
  alerts         list alerts
  show           one alert with its evidence
  close          mark alerts as resolved or as a false alarm
  search         search events
  disconnect     forget the server and delete the key

Administration:
  doctor         find out why something does not work
  serve          run the server in the foreground
  ship           send logs in the foreground
  user add       create an account (the password is read from the terminal or stdin)
  user reset-mfa turn off two-step login for someone who lost the phone
  token add      create an ingest token
  threat import  create or replace a threat list, from a file or stdin
  rules check    compile rules and report errors
  backup         copy the database and its keys while the server runs
  audit verify   check the audit log for tampering
  health         exit with 0 if a server answers, for container health checks
  version        print the version

Run "yamori <command> -h" for flags.`

func main() {
	if err := run(os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		if errors.Is(err, errFound) {
			os.Exit(3)
		}
		fmt.Fprintln(os.Stderr, "yamori:", err)
		os.Exit(1)
	}
}

var commands = map[string]func([]string) error{
	"check": func(a []string) error { return watch("check", a) }, "watch": func(a []string) error { return watch("watch", a) },
	"top": top, "scan": scan, "install": install, "invite": invite, "join": join, "uninstall": uninstall, "update": update, "doctor": doctor, "version": version, "--version": version, "demo": demo,
	"connect": connect, "disconnect": disconnect, "status": status, "alerts": listAlerts, "show": showAlert, "close": closeAlerts, "search": search,
	"serve": serve, "ship": shipLogs, "user add": userAdd, "user reset-mfa": userResetMFA, "token add": tokenAdd,
	"threat import": threatImport, "rules check": rulesCheck, "backup": backup, "audit verify": auditVerify, "health": health,
}

func run(args []string) error {
	for n := min(2, len(args)); n > 0; n-- {
		if f := commands[strings.Join(args[:n], " ")]; f != nil {
			return f(args[n:])
		}
	}
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Println(usage)
		return nil
	}
	fmt.Fprintln(os.Stderr, usage)
	return fmt.Errorf("unknown command %q", args[0])
}

func health(args []string) error {
	f := flag.NewFlagSet("health", flag.ContinueOnError)
	url := f.String("url", "http://127.0.0.1:8787", "server address")
	if err := f.Parse(args); err != nil {
		return err
	}
	res, err := (&http.Client{Timeout: 2 * time.Second}).Get(strings.TrimSuffix(*url, "/") + "/healthz")
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New("server answered " + res.Status)
	}
	return nil
}

func flags(name string) (*flag.FlagSet, *string) {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	return f, f.String("data", "data", "data directory")
}

// existing opens the database of a server. A new one in the wrong directory would look like
// success: a token from it opens nothing.
func existing(dir string) (*store.Store, error) {
	if _, err := os.Stat(filepath.Join(dir, "yamori.db")); errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("there is no Yamori database in %q, name the data directory of the server with -data (%s after yamori install)", dir, serverData)
	} else if err != nil {
		return nil, err
	}
	return store.Open(dir)
}

func userAdd(args []string) error {
	f, data := flags("user add")
	name := f.String("name", "", "user name")
	role := f.String("role", "viewer", "viewer, analyst or admin")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *name == "" || auth.ParseRole(*role) == 0 {
		return errors.New("a -name and a valid -role are required")
	}
	pw, err := readPassword()
	if err != nil {
		return err
	}
	if err := auth.CheckPolicy(pw); err != nil {
		return err
	}
	st, err := store.Open(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	if err := st.AddUser(ctx, *name, auth.HashPassword(pw), *role); err != nil {
		return err
	}
	return st.Audit(ctx, "cli", "user.create", *name, *role, "")
}

func userResetMFA(args []string) error {
	f, data := flags("user reset-mfa")
	name := f.String("name", "", "user name")
	if err := f.Parse(args); err != nil {
		return err
	}
	st, err := existing(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	u, err := st.UserByName(ctx, *name)
	if err != nil {
		return err
	}
	return errors.Join(st.ClearMFA(ctx, u.ID), st.Audit(ctx, "cli", "mfa.reset", u.Name, "", ""))
}

// readPassword never takes the password as a flag, where other users could see it in ps.
func readPassword() (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		s, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if s = strings.TrimRight(s, "\r\n"); s != "" {
			err = nil
		}
		return s, err
	}
	fmt.Fprint(os.Stderr, tr("Password")+": ")
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return string(b), err
}

func tokenAdd(args []string) error {
	f, data := flags("token add")
	name := f.String("name", "agent", "label for the token")
	if err := f.Parse(args); err != nil {
		return err
	}
	st, err := existing(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	tok := auth.NewToken("ymr_")
	ctx := context.Background()
	if err := errors.Join(st.AddToken(ctx, *name, auth.HashToken(tok)), st.Audit(ctx, "cli", "token.create", *name, "", "")); err != nil {
		return err
	}
	fmt.Println(tok)
	return nil
}

func backup(args []string) error {
	f, data := flags("backup")
	to := f.String("to", "", "directory to create")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *to == "" {
		return errors.New("-to is required")
	}
	if err := store.Backup(context.Background(), *data, *to); err != nil {
		return err
	}
	fmt.Printf("Backup written to %s. It contains the keys, so store it like a password.\n", *to)
	return nil
}

// threatImport suits a cron job that downloads a public feed. A running server notices the
// change within a minute.
func threatImport(args []string) error {
	f, data := flags("threat import")
	name := f.String("name", "", "name of the list")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *name == "" || strings.ContainsAny(*name, " \t\n") {
		return errors.New("a -name without spaces is required")
	}
	var in io.Reader = os.Stdin
	if f.NArg() > 0 {
		file, err := os.Open(f.Arg(0))
		if err != nil {
			return err
		}
		defer file.Close()
		in = file
	}
	text, err := io.ReadAll(io.LimitReader(in, 64<<20))
	if err != nil {
		return err
	}
	items, skipped := enrich.Parse(string(text))
	if len(items) == 0 { // a failed download must not empty a list that works
		return errors.New("no address, domain or file hash was found, the list was not changed")
	}
	st, err := existing(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := errors.Join(st.SaveThreatList(context.Background(), *name, items, "cli"),
		st.Audit(context.Background(), "cli", "list.save", *name, "", "")); err != nil {
		return err
	}
	fmt.Printf("%s: %d entries, %d lines skipped\n", *name, len(items), len(skipped))
	return nil
}

func ruleFS(dir string) fs.FS {
	if dir == "" {
		return rules.Files
	}
	return os.DirFS(dir)
}

const extraHelp = "comma separated directories or .zip files with more Sigma rules, such as a SigmaHQ release"

func paths(list string) []string {
	return strings.FieldsFunc(list, func(r rune) bool { return r == ',' })
}

func loadRules(dir, extra string) (*sigma.Engine, error) {
	set, err := ruleset.Read(ruleFS(dir), paths(extra)...)
	if err != nil {
		return nil, err
	}
	return sigma.NewEngine(set.Rules, set.Correlations)
}

func rulesCheck(args []string) error {
	f := flag.NewFlagSet("rules check", flag.ContinueOnError)
	dir := f.String("rules", "", "rule directory (default: bundled rules)")
	extra := f.String("extra-rules", "", extraHelp)
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() > 0 {
		return fmt.Errorf("unexpected %q, name the directory with -rules", f.Arg(0))
	}
	e, err := loadRules(*dir, *extra)
	if err != nil {
		return err
	}
	fmt.Printf("%d rules and %d correlations are valid\n", len(e.Rules), len(e.Correlations))
	return nil
}

func auditVerify(args []string) error {
	f, data := flags("audit verify")
	if err := f.Parse(args); err != nil {
		return err
	}
	st, err := existing(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	n, head, err := st.VerifyAudit(context.Background())
	if err != nil {
		return err
	}
	fmt.Printf("%d entries intact\nhead %s\n", n, head)
	return nil
}
