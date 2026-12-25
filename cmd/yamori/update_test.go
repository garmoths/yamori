package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"yamori/internal/auth"
	"yamori/internal/build"
	"yamori/internal/logs"
	"yamori/internal/store"
)

func TestUpdateAndDoctor(t *testing.T) {
	silence(t)
	settle = 0
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	s := server(t)
	defer s.stop()
	ctx := context.Background()
	st, err := store.Open(s.data)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddToken(ctx, "web1", auth.HashToken("ymr_t")); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if err := os.MkdirAll(filepath.Join(s.data, "downloads"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(s.data, "downloads/yamori-linux-"+runtime.GOARCH), "new")

	root := t.TempDir()
	for p, text := range map[string]string{program: "old", tokenPath: "ymr_t\n", units + "yamori-agent.service": agentUnit(s.address, s.pin, []logs.Source{{Format: "journald"}}), "/var/log/auth.log": ""} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(root, p), text)
	}
	installed := func() string { b, _ := os.ReadFile(filepath.Join(root, program)); return string(b) }
	broken := "" // the content of a program that fails, and where
	stage := ""
	m := machine{root: root, run: func(name string, args ...string) error {
		if args[0] == "version" {
			if b, _ := os.ReadFile(name); string(b) == broken && stage == "start" {
				return errors.New("exec format error")
			}
		}
		if args[0] == "is-active" && installed() == broken && stage == "service" {
			return errors.New("failed")
		}
		return nil
	}}

	if err := m.update(ctx, false); err != nil || installed() != "old" {
		t.Errorf("the same version was downloaded: %v", err)
	}
	broken = "new"
	for _, stage = range []string{"start", "service"} {
		if err := m.update(ctx, true); err == nil || installed() != "old" {
			t.Errorf("%s: %q is installed after %v", stage, installed(), err)
		}
	}
	broken = ""
	if err := m.update(ctx, true); err != nil || installed() != "new" {
		t.Errorf("%q is installed: %v", installed(), err)
	}
	if left, _ := filepath.Glob(filepath.Join(root, "/usr/local/bin/*")); len(left) != 1 {
		t.Errorf("left over: %v", left)
	}

	bad := func() (names []string) {
		for _, f := range m.examine(ctx) {
			if f.bad {
				names = append(names, f.name)
			}
			if f.bad && f.help == "" {
				t.Errorf("%s gives no advice", f.name)
			}
		}
		return names
	}
	if got := bad(); got != nil {
		t.Errorf("a healthy agent has faults: %v", got)
	}
	write(t, filepath.Join(root, tokenPath), "ymr_wrong")
	if got := bad(); !slices.Equal(got, []string{"Connection"}) {
		t.Errorf("wrong token: %v", got)
	}
	write(t, filepath.Join(root, units+"yamori.service"), "")
	if got := bad(); !slices.Equal(got, []string{"Backup", "Connection"}) && !slices.Equal(got, []string{"Disk", "Backup", "Connection"}) {
		t.Errorf("server without a backup: %v", got)
	}
	if err := m.update(ctx, true); err == nil || !strings.Contains(err.Error(), "install") {
		t.Errorf("a server updated itself from itself: %v", err)
	}
}

func TestAgentConfig(t *testing.T) {
	root := t.TempDir()
	m := machine{root: root}
	for _, pin := range []string{"", "sha256//ab+/c="} {
		for p, text := range map[string]string{tokenPath: "ymr_x\n", units + "yamori-agent.service": agentUnit("https://a.example:8787/100%", pin, []logs.Source{{Format: "nginx", Path: "/x -url"}})} {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(root, p), text)
		}
		if c, err := m.agent(); err != nil || c != (agentConfig{"https://a.example:8787/100%", pin, "ymr_x"}) {
			t.Errorf("%+v %v", c, err)
		}
	}
}

func TestVersion(t *testing.T) {
	if out, err := output(t, "version"); err != nil || !strings.HasPrefix(out, "yamori "+build.Number+" ") {
		t.Errorf("%q %v", out, err)
	}
	log, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil || !strings.Contains(string(log), "\n## "+build.Number+" ") {
		t.Errorf("CHANGELOG.md does not describe version %s: %v", build.Number, err)
	}
}
