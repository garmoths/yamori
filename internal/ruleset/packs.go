package ruleset

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"yamori/internal/detect"
	"yamori/internal/event"
	"yamori/internal/sigma"
)

// A pack says how many of the community rules are used besides the bundled ones. More rules
// find more and raise more false alarms.
const (
	Basic    = "basic"    // none
	Balanced = "balanced" // tested ones of high and critical severity
	Wide     = "wide"     // all
)

// Release is one version of the community rules. It is downloaded when a pack needs it, since
// the rules have their own license. The hash is part of the program, so whoever takes over the
// download address cannot change what a server detects.
type Release struct {
	Name, URL, SHA256 string
	Size              int64
	Areas             map[string][2]int // rules in the balanced and in the wide pack
}

// Community is the release that this version of the program was measured with.
var Community = Release{
	Name:   "sigmahq-r2026-07-01",
	URL:    "https://github.com/SigmaHQ/sigma/releases/download/r2026-07-01/sigma_all_rules.zip",
	SHA256: "5725c91b5813587ad6a4b0b8e0233fa44348b1595f818d8b7fd39d6033385085",
	Size:   3172748,
	Areas: map[string][2]int{"linux": {78, 183}, "web": {66, 83}, "windows": {1396, 2571}, "macos": {8, 52},
		"cloud": {77, 258}, "network": {55, 105}, "other": {36, 50}},
}

// ErrDownload is reported when the community rules cannot be fetched.
var ErrDownload = errors.New("the community rules could not be downloaded")

// areas are kinds of logs. Community rules for a kind that never arrived are not loaded: they
// cannot match, and most of them are for Windows.
var areas = []string{"other", "linux", "web", "windows", "macos", "cloud", "network"}

const always = 1 // the bit of "other", for rules that fit no area

func areaOf(l event.LogSource) uint32 {
	bit := func(name string) uint32 { return 1 << slices.Index(areas, name) }
	kind := func(s string) uint32 {
		switch strings.ToLower(s) {
		case "linux", "macos":
			return bit(strings.ToLower(s))
		case "windows", "rpc_firewall":
			return bit("windows")
		case "webserver":
			return bit("web")
		case "aws", "azure", "gcp", "okta", "m365", "github", "bitbucket", "kubernetes":
			return bit("cloud")
		case "cisco", "zeek", "fortigate", "fortios", "fortinet", "paloalto", "firewall", "dns", "proxy":
			return bit("network")
		}
		return 0
	}
	return kind(l.Product) | kind(l.Category)
}

// Saw notes which kinds of logs arrive. It runs for every event.
func (m *Manager) Saw(ev *event.Event) {
	if a := areaOf(ev.Source); a&^m.seen.Load() != 0 {
		m.seen.Or(a)
		select {
		case m.grown <- struct{}{}:
		default:
		}
	}
}

func (m *Manager) loadPack(ctx context.Context) error {
	pack, err := m.st.Setting(ctx, "rule_pack")
	if err != nil {
		return err
	}
	if m.pack = pack; !slices.Contains([]string{Balanced, Wide}, pack) {
		m.pack = Basic
	}
	seen, err := m.st.Setting(ctx, "rule_areas")
	m.seen.Store(always)
	for i, a := range areas {
		if slices.Contains(strings.Fields(seen), a) {
			m.seen.Or(1 << i)
		}
	}
	return err
}

// Watch loads the rules for a kind of logs soon after the first of them arrived, and fetches a
// release that is missing, for example after an update of the program.
func (m *Manager) Watch(ctx context.Context, every time.Duration) {
	complete := func() {
		m.mu.Lock()
		pack := m.pack
		m.mu.Unlock()
		if pack == Basic || m.verified() {
			return
		}
		if err := m.fetch(ctx); err != nil {
			slog.Warn("rule pack is not complete, trying again later", "err", err)
		} else if err := m.Reload(ctx); err != nil {
			slog.Error("rules not reloaded", "err", err)
		}
	}
	complete()
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			complete()
		case <-m.grown:
			select { // several kinds often start together
			case <-ctx.Done():
				return
			case <-time.After(settle):
			}
			if err := m.grow(ctx); err != nil && ctx.Err() == nil {
				slog.Error("rules for new logs not loaded", "err", err)
			}
		}
	}
}

var settle = 2 * time.Second

func (m *Manager) grow(ctx context.Context) error {
	seen, names := m.seen.Load(), []string{}
	for i, a := range areas {
		if seen&(1<<i) != 0 {
			names = append(names, a)
		}
	}
	if err := m.st.SetSetting(ctx, "rule_areas", strings.Join(names, " ")); err != nil {
		return err
	}
	m.mu.Lock()
	pack := m.pack
	m.mu.Unlock()
	if pack == Basic {
		return nil
	}
	return m.Reload(ctx)
}

func (m *Manager) dir() string { return filepath.Join(m.st.Dir(), "rules") }

func (m *Manager) file() string { return filepath.Join(m.dir(), Community.Name+".zip") }

// verified reports whether the release is on disk and unchanged.
func (m *Manager) verified() bool {
	f, err := os.Open(m.file())
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	_, err = io.Copy(h, f)
	return err == nil && hex.EncodeToString(h.Sum(nil)) == Community.SHA256
}

// available returns the file to read. Until a new release has arrived the previous one stays
// in use, because fewer rules would be worse than older ones.
func (m *Manager) available() string {
	if m.verified() {
		return m.file()
	}
	old, _ := filepath.Glob(filepath.Join(m.dir(), "sigmahq-*.zip"))
	old = slices.DeleteFunc(old, func(p string) bool { return p == m.file() })
	if len(old) == 0 {
		return ""
	}
	return slices.Max(old)
}

// fetch downloads the release unless it is there already.
func (m *Manager) fetch(ctx context.Context) error {
	m.fetching.Lock()
	defer m.fetching.Unlock()
	if m.verified() {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	if err := m.download(ctx); err != nil {
		return fmt.Errorf("%w: %v", ErrDownload, err)
	}
	all, _ := filepath.Glob(filepath.Join(m.dir(), "sigmahq-*.zip"))
	for _, p := range all {
		if p != m.file() {
			os.Remove(p)
		}
	}
	return nil
}

func (m *Manager) download(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, Community.URL, nil)
	if err != nil {
		return err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New("the download server answered " + res.Status)
	}
	if err := os.MkdirAll(m.dir(), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(m.dir(), "download-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(tmp, h), io.LimitReader(res.Body, Community.Size+1))
	if err := errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != Community.SHA256 {
		return errors.New("the file is not the one this version expects")
	}
	return os.Rename(tmp.Name(), m.file())
}

// read returns the bundled and extra rules together with those of a pack.
func (m *Manager) read(ctx context.Context, pack string) (sigma.Set, error) {
	set, err := Read(m.files, m.extra...)
	if err != nil || pack == Basic {
		return set, err
	}
	file := m.available()
	if file == "" {
		slog.Warn("the community rules are missing, only the other rules are in use")
		return set, nil
	}
	own, err := m.st.CustomRules(ctx)
	if err != nil {
		return set, err
	}
	mine := map[string]bool{}
	for _, c := range own {
		mine[c.ID] = true // a changed copy takes the place of the original
	}
	seen := m.seen.Load()
	set, skipped, err := sigma.ReadExtra(set, file, func(r *sigma.Rule) bool {
		if area := areaOf(r.LogSource); area != 0 && area&seen == 0 || mine[r.ID] {
			return false
		}
		return pack == Wide || (r.Status == "stable" || r.Status == "test") && (r.Level == "high" || r.Level == "critical")
	})
	if len(skipped) > 0 {
		slog.Warn("community rules left out", "count", len(skipped), "first", skipped[0])
	}
	return set, err
}

func known(pack string) error {
	if !slices.Contains([]string{Basic, Balanced, Wide}, pack) {
		return invalid("unknown pack %q", pack)
	}
	return nil
}

// UsePack puts a pack into effect and downloads its rules first if they are missing. The rules
// in off, which a trial has shown to be noisy here, start switched off.
func (m *Manager) UsePack(ctx context.Context, pack, by string, off ...string) error {
	if err := known(pack); err != nil {
		return err
	}
	if pack != Basic {
		if err := m.fetch(ctx); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	set, err := m.read(ctx, pack)
	if err != nil {
		return err
	}
	all := set.IDs()
	for _, id := range off {
		if !slices.Contains(all, id) {
			return invalid("the pack has no rule %s", id)
		}
	}
	for _, id := range off {
		if err := m.st.SetRuleEnabled(ctx, id, false, by); err != nil {
			return err
		}
	}
	if err := m.st.SetSetting(ctx, "rule_pack", pack); err != nil {
		return err
	}
	e, err := m.prepare(ctx, set)
	if err != nil {
		return errors.Join(err, m.st.SetSetting(ctx, "rule_pack", m.pack))
	}
	m.pack = pack
	m.pipe.SetDetector(detect.Replace(m.pipe.Detector(), e))
	return nil
}

// TryPack returns the rules a pack would put into effect.
func (m *Manager) TryPack(ctx context.Context, pack string) (*sigma.Engine, error) {
	if err := known(pack); err != nil {
		return nil, err
	}
	if pack != Basic {
		if err := m.fetch(ctx); err != nil {
			return nil, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	set, err := m.read(ctx, pack)
	if err != nil {
		return nil, err
	}
	e, err := link(set, m.custom)
	if err != nil {
		return nil, err
	}
	return e, m.disable(ctx, e)
}

// Area is one kind of logs and how many community rules look at it.
type Area struct {
	Name     string `json:"name"`
	Seen     bool   `json:"seen"`
	Balanced int    `json:"balanced"`
	Wide     int    `json:"wide"`
}

// Packs describes the choice.
type Packs struct {
	Pack     string `json:"pack"`
	Release  string `json:"release"`
	Download int64  `json:"download"` // bytes that a larger pack still has to fetch
	Own      int    `json:"own"`      // rules in use whatever the pack
	Areas    []Area `json:"areas"`
}

func (m *Manager) Packs() Packs {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := Packs{Pack: m.pack, Release: Community.Name}
	if !m.verified() {
		p.Download = Community.Size
	}
	for _, r := range m.base.Rules {
		if !strings.HasPrefix(r.Pack, "sigmahq-") {
			p.Own++
		}
	}
	p.Own += len(m.base.Correlations)
	seen := m.seen.Load()
	for i, a := range areas {
		n := Community.Areas[a]
		p.Areas = append(p.Areas, Area{a, seen&(1<<i) != 0, n[0], n[1]})
	}
	return p
}
