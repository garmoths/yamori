package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"yamori/internal/build"
	"yamori/internal/client"
)

func version([]string) error {
	fmt.Println(build.String())
	return nil
}

// agentConfig reads what "yamori join" wrote into the service file.
type agentConfig struct{ address, pin, token string }

var unitFlag = regexp.MustCompile(`(?m)^ExecStart=.*? -(?:url) "([^"]*)"(?:.*? -pin "([^"]*)")?`)

func (m machine) agent() (c agentConfig, err error) {
	unit, err := os.ReadFile(m.path(units + "yamori-agent.service"))
	if err != nil {
		return c, err
	}
	f := unitFlag.FindSubmatch(unit)
	if f == nil {
		return c, errors.New("the service file names no server")
	}
	undo := strings.NewReplacer("%%", "%", "$$", "$")
	c.address, c.pin = undo.Replace(string(f[1])), undo.Replace(string(f[2]))
	token, err := os.ReadFile(m.path(tokenPath))
	c.token = strings.TrimSpace(string(token))
	return c, err
}

// call sends a request with the token of this machine.
func (c agentConfig) call(ctx context.Context, method, path string, wait time.Duration) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.address+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Yamori-Version", build.Number)
	res, err := client.HTTP(c.pin, wait).Do(req)
	if err != nil {
		return nil, fmt.Errorf("the server does not answer: %w", err)
	}
	if res.StatusCode >= 300 {
		res.Body.Close()
		return nil, errors.New("the server answered " + res.Status)
	}
	return res, nil
}

// update brings an agent to the version of its server.
func update(args []string) error {
	f := flag.NewFlagSet("update", flag.ContinueOnError)
	force := f.Bool("force", false, "download the program even if the version is the same")
	if err := f.Parse(args); err != nil {
		return err
	}
	m, err := thisMachine()
	if err != nil {
		return err
	}
	ctx, stop := untilStopped()
	defer stop()
	return m.update(ctx, *force)
}

func (m machine) update(ctx context.Context, force bool) error {
	if _, err := os.Stat(m.path(units + "yamori.service")); err == nil {
		return errors.New("this is the server: copy the new program here and run it with: sudo ./yamori install")
	}
	c, err := m.agent()
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("this machine is not connected to a server, see yamori join")
	} else if err != nil {
		return err
	}
	res, err := c.call(ctx, "POST", "/api/v1/heartbeat", 10*time.Second)
	if err != nil {
		return err
	}
	res.Body.Close()
	theirs := res.Header.Get("Yamori-Version")
	if theirs == build.Number && !force {
		say("Version %s is already the version of the server.", theirs)
		return nil
	}
	res, err = c.call(ctx, "GET", "/download/yamori-linux-"+runtime.GOARCH, 10*time.Minute)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	to := m.path(program)
	fresh, old := filepath.Join(filepath.Dir(to), ".yamori.new"), to+".old"
	defer os.Remove(fresh)
	out, err := os.OpenFile(fresh, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, res.Body)
	if err := errors.Join(err, out.Close()); err != nil {
		return err
	}
	if err := m.run(fresh, "version"); err != nil {
		return fmt.Errorf("the new program does not run here, nothing was changed: %w", err)
	}
	// The old program stays until the new one has proven itself.
	if err := errors.Join(os.Rename(to, old), os.Rename(fresh, to)); err != nil {
		return errors.Join(err, os.Rename(old, to))
	}
	if err := m.restartAgent(ctx); err != nil {
		return errors.Join(fmt.Errorf("the new version does not work, the old one is back: %w", err), os.Rename(old, to), m.restartAgent(ctx))
	}
	say("This machine now runs version %s.", theirs)
	return os.Remove(old)
}

func (m machine) restartAgent(ctx context.Context) error {
	if err := m.start("yamori-agent.service"); err != nil {
		return err
	}
	select {
	case <-time.After(settle):
	case <-ctx.Done():
	}
	if err := m.run("systemctl", "is-active", "--quiet", "yamori-agent.service"); err != nil {
		return errors.New("the agent stopped right after its start, see journalctl -u yamori-agent")
	}
	return nil
}
