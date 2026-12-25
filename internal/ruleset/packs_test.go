package ruleset

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"yamori/internal/detect"
	"yamori/internal/event"
	"yamori/internal/sigma"
	"yamori/internal/store"
)

func rule(id, source, level, status string) string {
	return fmt.Sprintf("title: %s\nid: %s\nstatus: %s\nlevel: %s\nlogsource: {%s}\ndetection: {s: {user: x}, condition: s}\n", id, id, status, level, source)
}

// release pretends to be the download server and counts how often it is asked.
func release(t *testing.T, rules ...string) *atomic.Int32 {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for i, r := range rules {
		w, err := z.Create(fmt.Sprintf("rules/%d.yml", i))
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(r))
	}
	z.Close()
	asked := new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { asked.Add(1); w.Write(b.Bytes()) }))
	sum, old, wait := sha256.Sum256(b.Bytes()), Community, settle
	Community.URL, Community.SHA256, Community.Size = srv.URL, hex.EncodeToString(sum[:]), int64(b.Len())
	settle = 0
	t.Cleanup(func() { srv.Close(); Community, settle = old, wait })
	return asked
}

func ids(p *pipe) []string {
	var out []string
	for _, r := range p.d.Engine().Rules {
		out = append(out, r.ID)
	}
	slices.Sort(out)
	return out
}

var community = []string{
	rule("linux-high", "product: linux", "high", "test"), rule("linux-medium", "product: linux", "medium", "test"),
	rule("linux-new", "product: linux", "critical", "experimental"), rule("windows-high", "product: windows, category: process_creation", "high", "stable"),
	rule("web-high", "category: webserver", "high", "stable"), rule("any-high", "category: antivirus", "high", "test"), rule("root", "product: linux", "high", "test"),
}

func open(t *testing.T, dir string) (*Manager, *pipe, *store.Store) {
	t.Helper()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	m, e, err := Load(t.Context(), fstest.MapFS{"a.yml": {Data: []byte(base)}}, st)
	if err != nil {
		t.Fatal(err)
	}
	p := &pipe{d: detect.New(e)}
	m.Use(p)
	return m, p, st
}

func TestPacks(t *testing.T) {
	asked := release(t, community...)
	dir := t.TempDir()
	m, p, st := open(t, dir)
	want := func(when string, more ...string) {
		t.Helper()
		if got, all := ids(p), slices.Sorted(slices.Values(append(more, "fail"))); !slices.Equal(got, all) {
			t.Errorf("%s: %q, want %q", when, got, all)
		}
	}
	linux := &event.Event{Source: event.LogSource{Product: "Linux", Service: "sshd"}}
	m.Saw(linux)
	if err := m.grow(t.Context()); err != nil {
		t.Fatal(err)
	}
	want("nothing chosen")
	if asked.Load() != 0 {
		t.Error("something was downloaded without being asked for")
	}
	if e, err := m.TryPack(t.Context(), Wide); err != nil || len(e.Rules) != 6 {
		t.Errorf("trial: %v", err)
	}
	want("only tried")
	if err := m.UsePack(t.Context(), Balanced, "a"); err != nil {
		t.Fatal(err)
	}
	want("balanced", "linux-high", "any-high", "root")
	if err := m.UsePack(t.Context(), Wide, "a"); err != nil {
		t.Fatal(err)
	}
	want("wide", "linux-high", "linux-medium", "linux-new", "any-high", "root")
	if err := m.UsePack(t.Context(), Wide, "a", "linux-new"); err != nil || !p.d.Engine().Disabled("linux-new") || p.d.Engine().Disabled("linux-high") {
		t.Errorf("a noisy rule was not switched off: %v", err)
	}
	if err := m.UsePack(t.Context(), Balanced, "a", "linux-new"); !errors.Is(err, ErrInvalid) {
		t.Errorf("a rule of another pack was accepted: %v", err)
	}
	if asked.Load() != 1 {
		t.Errorf("downloaded %d times", asked.Load())
	}
	// Someone changed a community rule. The copy with the same id is the one that counts.
	if _, err := m.Save(t.Context(), extra, "", "a"); err == nil {
		t.Error("an id was used twice")
	}
	if err := m.UsePack(t.Context(), Basic, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Save(t.Context(), extra, "", "a"); err != nil {
		t.Fatal(err)
	}
	if err := m.UsePack(t.Context(), Balanced, "a"); err != nil {
		t.Fatal(err)
	}
	want("own copy", "linux-high", "any-high", "root")
	if i := slices.IndexFunc(p.d.Engine().Rules, func(r *sigma.Rule) bool { return r.ID == "root" }); p.d.Engine().Rules[i].Title != "Root" || len(m.Problems()) != 0 {
		t.Errorf("the own rule gave way: %v", m.Problems())
	}
	if err := m.UsePack(t.Context(), "huge", "a"); !errors.Is(err, ErrInvalid) {
		t.Errorf("%v", err)
	}
	if s := m.Packs(); s.Pack != Balanced || s.Download != 0 || s.Own != 2 || !s.Areas[1].Seen || s.Areas[3].Seen {
		t.Errorf("%+v", s)
	}
	st.Close()

	// The choice and the kinds of logs survive a restart.
	_, p, st = open(t, dir)
	want("restarted", "linux-high", "any-high", "root")
	st.Close()

	// A changed file is not used, and a new one is fetched.
	if err := os.WriteFile(filepath.Join(dir, "rules", Community.Name+".zip"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, p, st = open(t, dir)
	defer st.Close()
	want("damaged file", "root")
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { m.Watch(ctx, time.Hour); close(done) }()
	defer func() { stop(); <-done }()
	m.Saw(&event.Event{Source: event.LogSource{Product: "nginx", Category: "webserver"}})
	for range 500 {
		m.mu.Lock()
		n := len(p.d.Engine().Rules)
		m.mu.Unlock()
		if n == 5 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	want("first web log", "linux-high", "any-high", "root", "web-high")
}

func TestReleaseIsPinned(t *testing.T) {
	release(t, community...)
	good := Community.SHA256
	Community.SHA256 = strings.Repeat("0", 64)
	dir := t.TempDir()
	m, p, st := open(t, dir)
	defer st.Close()
	if err := m.UsePack(t.Context(), Balanced, "a"); !errors.Is(err, ErrDownload) || len(ids(p)) != 1 || m.Packs().Pack != Basic {
		t.Errorf("another file was accepted: %v", err)
	}
	if left, _ := os.ReadDir(filepath.Join(dir, "rules")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	Community.SHA256 = good
	if err := m.UsePack(t.Context(), Balanced, "a"); err != nil {
		t.Fatal(err)
	}
	// An update of the program names another release, which cannot be reached at first.
	Community.Name, Community.SHA256, Community.URL = "sigmahq-r9999-01-01", strings.Repeat("0", 64), "http://127.0.0.1:1"
	if err := m.Reload(t.Context()); err != nil || len(ids(p)) != 2 {
		t.Errorf("the previous release was dropped: %v %q", err, ids(p))
	}
}

// The numbers in Community are shown before anything is downloaded. This compares them with
// the release itself: YAMORI_SIGMA=/path/to/sigma_all_rules.zip go test ./internal/ruleset
func TestCommunityNumbers(t *testing.T) {
	file := os.Getenv("YAMORI_SIGMA")
	if file == "" {
		t.Skip("YAMORI_SIGMA is not set")
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "rules"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rules", Community.Name+".zip"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	m, p, st := open(t, dir)
	defer st.Close()
	if s := m.Packs(); s.Download != 0 || int64(len(b)) != Community.Size {
		t.Fatal("this is another release")
	}
	got := map[string][2]int{}
	m.seen.Store(1<<len(areas) - 1)
	for i, pack := range []string{Balanced, Wide} {
		at := time.Now()
		if err := m.UsePack(t.Context(), pack, "a"); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %d rules in %s", pack, len(ids(p)), time.Since(at))
		for _, r := range p.d.Engine().Rules {
			if r.Pack == "" {
				continue
			}
			name := "other"
			if a := areaOf(r.LogSource); a != 0 {
				for i, n := range areas {
					if a == 1<<i {
						name = n
					}
				}
			}
			n := got[name]
			n[i]++
			got[name] = n
		}
	}
	if !maps.Equal(got, Community.Areas) {
		t.Errorf("got %v", got)
	}
}
