package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/term"

	"yamori/deploy"
	"yamori/internal/auth"
	"yamori/internal/build"
	"yamori/internal/client"
	"yamori/internal/console"
	"yamori/internal/logs"
	"yamori/internal/ruleset"
	"yamori/internal/selfcert"
	"yamori/internal/store"
)

const (
	program    = "/usr/local/bin/yamori"
	units      = "/etc/systemd/system/"
	tokenPath  = "/etc/yamori/token"
	serverData = "/var/lib/yamori"
	agentData  = "/var/lib/yamori-agent"
)

// machine is the system that is being set up. Tests use another root and record the commands.
type machine struct {
	root string
	run  func(name string, args ...string) error
	self string // the program to install
}

func thisMachine() (machine, error) {
	if runtime.GOOS != "linux" {
		return machine{}, errors.New("this sets up a systemd service, which only Linux has; here use yamori serve, yamori ship or yamori join -here")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return machine{}, errors.New("systemd is not running here; use yamori serve, yamori ship or yamori join -here")
	}
	if os.Geteuid() != 0 {
		return machine{}, errors.New("run this with sudo")
	}
	self, err := os.Executable()
	return machine{root: "/", self: self, run: func(name string, args ...string) error {
		out, err := exec.Command(name, args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s %s: %w\n%s", name, strings.Join(args, " "), err, out)
		}
		return nil
	}}, err
}

func (m machine) path(p string) string { return filepath.Join(m.root, p) }

// write replaces a file in one step, so that a service never sees half of it.
func (m machine) write(p, text string, mode os.FileMode) error {
	p = m.path(p)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(p+".new", []byte(text), mode); err != nil {
		return err
	}
	return os.Rename(p+".new", p)
}

// unit writes a service file unless the administrator has changed it.
func (m machine) unit(name, text string) error {
	old, err := os.ReadFile(m.path(units + name))
	if err == nil && string(old) != text {
		say("%s was changed by hand and stays as it is.", units+name)
		return nil
	}
	return m.write(units+name, text, 0o644)
}

func (m machine) installProgram() error {
	to := m.path(program)
	if a, err := os.Stat(m.self); err != nil {
		return err
	} else if b, err := os.Stat(to); err == nil && os.SameFile(a, b) {
		return nil
	}
	in, err := os.Open(m.self)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(to+".new", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err := errors.Join(err, out.Close()); err != nil {
		return err
	}
	return os.Rename(to+".new", to) // works while the old program runs
}

func (m machine) start(service string) error {
	for _, args := range [][]string{{"daemon-reload"}, {"enable", service}, {"restart", service}} {
		if err := m.run("systemctl", args...); err != nil {
			return err
		}
	}
	return nil
}

// install turns this machine into a server that also watches itself.
func install(args []string) error {
	f := flag.NewFlagSet("install", flag.ContinueOnError)
	look := f.Bool("check", false, "only show what is found on this machine, change nothing")
	pack := f.String("pack", "", "rules to use: basic, balanced or wide (default: ask)")
	alone := f.Bool("no-agent", false, "do not send the logs of this machine to the server")
	name := f.String("admin", "", "name of the first administrator (default: admin); the password is read from the terminal or stdin")
	if err := f.Parse(args); err != nil {
		return err
	}
	if !slices.Contains([]string{"", ruleset.Basic, ruleset.Balanced, ruleset.Wide}, *pack) {
		return errors.New("-pack must be basic, balanced or wide")
	}
	if *look {
		show(console.NewPrinter(os.Stdout), machine{root: "/"}.survey())
		return nil
	}
	m, err := thisMachine()
	if err != nil {
		return err
	}
	ctx, stop := untilStopped()
	defer stop()
	if _, err := os.Stat(m.path(units + "yamori.service")); err != nil {
		if m.listening()[8787] {
			return errors.New("another program already uses port 8787, stop it first; sudo ss -ltnp shows its name")
		}
		say("Found on this machine:")
		show(console.NewPrinter(os.Stdout), m.survey())
		fmt.Println()
	}
	say("Installing the server")
	if err := errors.Join(m.installProgram(), m.unit("yamori.service", deploy.ServerUnit),
		m.unit("yamori-backup.service", deploy.BackupUnit), m.unit("yamori-backup.timer", deploy.BackupTimer)); err != nil {
		return err
	}
	if err := m.start("yamori.service"); err != nil {
		return err
	}
	if err := m.run("systemctl", "enable", "--now", "yamori-backup.timer"); err != nil {
		return err
	}
	const here = "https://127.0.0.1:8787"
	needed, pin, err := waitForServer(ctx, here, m.path(serverData))
	if err != nil {
		return fmt.Errorf("the server did not start, see journalctl -u yamori: %w", err)
	}
	if needed {
		c := client.New(client.Profile{URL: here, Pin: pin})
		pw, err := firstAdmin(ctx, c, m.path(serverData), *name)
		if err != nil {
			return err
		}
		if pw != "" {
			var q asker
			if term.IsTerminal(int(os.Stdin.Fd())) {
				q = ask
			}
			if err := firstChoices(ctx, c, cmp.Or(*name, "admin"), pw, *pack, q); err != nil {
				return err
			}
		}
	}
	if _, err := os.Stat(m.path(tokenPath)); !*alone && err != nil {
		code, err := newInvite(ctx, m.path(serverData), 1)
		if err != nil {
			return err
		}
		if err := m.join(ctx, here, pin, code, hostName(), nil); err != nil {
			return err
		}
	} else if _, err := os.Stat(m.path(units + "yamori-agent.service")); err == nil { // an upgrade
		if err := m.restartAgent(ctx); err != nil {
			return err
		}
	}
	at := "https://" + outsideAddress() + ":8787"
	say(console.Running, at, pin, at)
	return nil
}

func waitForServer(ctx context.Context, address, data string) (needed bool, pin string, err error) {
	for range 60 {
		if pin, err = ownPin(data); err == nil {
			var state struct{ Needed bool }
			if err = client.New(client.Profile{URL: address, Pin: pin}).Do(ctx, "GET", "/setup", nil, &state); err == nil {
				return state.Needed, pin, nil
			}
		}
		select {
		case <-ctx.Done():
			return false, "", ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return false, "", err
}

// ownPin returns "" for a server with a certificate from elsewhere.
func ownPin(data string) (string, error) {
	if _, err := os.Stat(filepath.Join(data, "tls.key")); err != nil {
		return "", err
	}
	k, err := selfcert.Open(data)
	if err != nil {
		return "", err
	}
	return k.Pin()
}

// firstAdmin returns the password, or "" if the account has to be created in the browser.
func firstAdmin(ctx context.Context, c *client.Client, data, name string) (string, error) {
	code, err := os.ReadFile(filepath.Join(data, setupFile))
	if err != nil {
		return "", err
	}
	typed := term.IsTerminal(int(os.Stdin.Fd()))
	if name == "" && !typed {
		say("Create the first administrator in the browser with this setup code: %s", code)
		return "", nil
	}
	name = cmp.Or(name, "admin")
	for {
		if typed {
			fmt.Fprintf(os.Stderr, tr("Choose a password for the administrator %s, 12 or more characters.")+"\n", name)
		}
		pw, err := readPassword()
		if err != nil {
			return "", err
		}
		if err = auth.CheckPolicy(pw); err == nil {
			err = c.Do(ctx, "POST", "/setup", map[string]string{"code": string(code), "name": name, "password": pw}, nil)
		}
		if err == nil || !typed {
			return pw, err
		}
		fmt.Fprintln(os.Stderr, "yamori:", err)
	}
}

// outsideAddress guesses under which address others reach this machine.
func outsideAddress() string {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
			return n.IP.String()
		}
	}
	return hostName()
}

func newInvite(ctx context.Context, data string, machines int) (string, error) {
	if _, err := os.Stat(filepath.Join(data, "yamori.db")); err != nil {
		return "", fmt.Errorf("there is no server here: %w", err)
	}
	st, err := store.Open(data)
	if err != nil {
		return "", err
	}
	defer st.Close()
	code := auth.SetupCode()
	return code, errors.Join(st.AddInvite(ctx, auth.HashToken(code), time.Now().Add(time.Hour), machines),
		st.Audit(ctx, "cli", "invite.create", fmt.Sprintf("%d machines", machines), "", ""))
}

// invite prints the one command that connects another machine.
func invite(args []string) error {
	f := flag.NewFlagSet("invite", flag.ContinueOnError)
	data := f.String("data", serverData, "data directory of the server")
	address := f.String("url", "", "address of this server as others reach it")
	machines := f.Int("machines", 1, "how many machines may use the command")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *machines < 1 || *machines > 100 {
		return errors.New("-machines must be between 1 and 100")
	}
	at := "https://" + outsideAddress() + ":8787"
	if *address != "" {
		var err error
		if at, err = client.Address(*address); err != nil {
			return err
		}
	}
	code, err := newInvite(context.Background(), *data, *machines)
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("%w (try again with sudo)", err)
	} else if err != nil {
		return err
	}
	pin, err := ownPin(*data)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	say("Run this on the other server within an hour:")
	fmt.Printf("\n%s\n\n", joinCommand(at, code, pin))
	return nil
}

func joinCommand(address, code, pin string) string {
	if pin == "" {
		return fmt.Sprintf("curl -fsS %s/install.sh | sudo sh -s -- %s %s", address, address, code)
	}
	return fmt.Sprintf("curl -fsSk --pinnedpubkey '%s' %s/install.sh | sudo sh -s -- %s %s '%s'", pin, address, address, code, pin)
}

// join connects this machine to a server.
func join(args []string) error {
	f := flag.NewFlagSet("join", flag.ContinueOnError)
	pin := f.String("pin", "", "key of a server that made its own certificate, sha256//...")
	name := f.String("name", hostName(), "name of this machine")
	here := f.Bool("here", false, "do not install anything, send the logs until the command is stopped")
	f.Usage = func() {
		fmt.Fprintf(f.Output(), "Usage: yamori join [flags] URL CODE [journal | file | format=file ...]\n\nThe code comes from the Log sources page or from sudo yamori invite.\nWithout files, the logs of this machine are found by themselves.\n\n")
		f.PrintDefaults()
	}
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() < 2 {
		return errors.New("the address of the server and a code are needed")
	}
	address, err := client.Address(f.Arg(0))
	if err != nil {
		return err
	}
	ctx, stop := untilStopped()
	defer stop()
	if *here {
		sources, err := localSources(f.Args()[2:])
		if err != nil {
			return err
		}
		token, err := exchange(ctx, address, *pin, f.Arg(1), *name, "")
		if err != nil {
			return err
		}
		dir, err := os.MkdirTemp("", "yamori-join-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		say("Sending %s to %s. Stop with Ctrl-C.", sourceNames(sources), address)
		return deliver(address, *pin, token, dir, sources)
	}
	m, err := thisMachine()
	if err != nil {
		return err
	}
	if err := m.join(ctx, address, *pin, f.Arg(1), *name, f.Args()[2:]); err != nil {
		return err
	}
	if f.NArg() == 2 { // whoever names the files knows what is left out
		show(console.NewPrinter(os.Stdout), m.gaps(logs.Find(m.root)))
	}
	return nil
}

func exchange(ctx context.Context, address, pin, code, name, old string) (string, error) {
	var out struct{ Token string }
	err := client.New(client.Profile{URL: address, Pin: pin}).Do(ctx, "POST", "/join", map[string]string{"code": code, "name": name, "replaces": old}, &out)
	return out.Token, err
}

func (m machine) join(ctx context.Context, address, pin, code, name string, args []string) error {
	sources, err := []logs.Source(nil), error(nil)
	if len(args) > 0 {
		sources, err = localSources(args)
	} else if sources = logs.Find(m.root); len(sources) == 0 {
		err = errors.New("found no logs on this machine, name them after the code")
	}
	if err != nil {
		return err
	}
	if err := m.installProgram(); err != nil {
		return err
	}
	old, _ := os.ReadFile(m.path(tokenPath))
	token, err := exchange(ctx, address, pin, code, name, strings.TrimSpace(string(old)))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(m.path(filepath.Dir(tokenPath)), 0o700); err != nil {
		return err
	}
	// This unit names the server and the logs, so a new one always replaces the old one.
	if err := errors.Join(m.write(tokenPath, token+"\n", 0o600), m.write(units+"yamori-agent.service", agentUnit(address, pin, sources), 0o644)); err != nil {
		return err
	}
	if err := m.restartAgent(ctx); err != nil {
		return err
	}
	say("This machine now sends its logs to %s:", address)
	for _, s := range sources {
		fmt.Println("  " + sourceNames([]logs.Source{s}))
	}
	return nil
}

var settle = 2 * time.Second

// quoteUnit writes one word of a systemd command line.
func quoteUnit(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "$", "$$", "\n", " ").Replace(s) + `"`
}

func agentUnit(address, pin string, sources []logs.Source) string {
	words := []string{program, "ship", "-url", quoteUnit(address), "-token-file", "${CREDENTIALS_DIRECTORY}/token", "-state", agentData}
	if pin != "" {
		words = append(words, "-pin", quoteUnit(pin))
	}
	rights := ""
	for _, s := range sources {
		words = append(words, quoteUnit(s.String()))
		if s.Path == "" {
			rights += "SupplementaryGroups=systemd-journal\n"
		}
	}
	for _, s := range sources {
		if s.Path != "" {
			rights += "# Log files belong to different users, so the agent may read any file but write none.\nAmbientCapabilities=CAP_DAC_READ_SEARCH\nCapabilityBoundingSet=CAP_DAC_READ_SEARCH\n"
			break
		}
	}
	if !strings.Contains(rights, "CAP_") {
		rights += "CapabilityBoundingSet=\n"
	}
	return `# Written by "yamori join". Add logs at the end of ExecStart, then run:
#   systemctl daemon-reload && systemctl restart yamori-agent
[Unit]
Description=Yamori log agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=` + strings.Join(words, " ") + `
LoadCredential=token:` + tokenPath + `
DynamicUser=yes
` + rights + `StateDirectory=yamori-agent
UMask=0077
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
LockPersonality=yes
# The agent needs about 20 MB. The machine always comes first, and a fault cannot take it down.
Nice=10
CPUWeight=20
IOWeight=20
MemoryMax=256M
TasksMax=64
Environment=GOMEMLIMIT=128MiB

[Install]
WantedBy=multi-user.target
`
}

// uninstall removes the program and its services but never the collected data.
func uninstall(args []string) error {
	f := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	if err := f.Parse(args); err != nil {
		return err
	}
	m, err := thisMachine()
	if err != nil {
		return err
	}
	return m.uninstall()
}

func (m machine) uninstall() error {
	for _, u := range []string{"yamori-agent.service", "yamori-backup.timer", "yamori-backup.service", "yamori.service"} {
		if _, err := os.Stat(m.path(units + u)); err != nil {
			continue
		}
		if err := m.run("systemctl", "disable", "--now", u); err != nil {
			return err
		}
		if err := os.Remove(m.path(units + u)); err != nil {
			return err
		}
	}
	if err := m.run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	for _, p := range []string{tokenPath, program} {
		if err := os.Remove(m.path(p)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	say("%s was removed.", build.Name)
	for _, p := range []string{serverData, "/var/backups/yamori"} {
		if _, err := os.Stat(m.path(p)); err == nil {
			say("The data in %s was kept.", p)
		}
	}
	return nil
}
