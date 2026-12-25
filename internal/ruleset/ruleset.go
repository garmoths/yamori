// Package ruleset combines the shipped rules with the ones written in the browser and puts
// the result into effect.
package ruleset

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"yamori/internal/detect"
	"yamori/internal/sigma"
	"yamori/internal/store"
)

// ErrInvalid marks a rule the user has to correct.
var ErrInvalid = errors.New("invalid rule")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Pipeline is where a new detector is put to use.
type Pipeline interface {
	Detector() *detect.Detector
	SetDetector(*detect.Detector)
}

// Manager serializes rule changes.
type Manager struct {
	mu       sync.Mutex
	files    fs.FS
	extra    []string
	st       *store.Store
	pipe     Pipeline
	base     sigma.Set
	custom   map[string]sigma.Set
	problems map[string]string
	pack     string
	seen     atomic.Uint32 // kinds of logs that have arrived, see areas
	grown    chan struct{}
	fetching sync.Mutex
}

// Load reads all rules and returns the engine to start with. An invalid file is an error; a
// custom rule that no longer fits, for example after an update, is skipped and reported.
func Load(ctx context.Context, files fs.FS, st *store.Store, extra ...string) (*Manager, *sigma.Engine, error) {
	m := &Manager{files: files, st: st, extra: extra, grown: make(chan struct{}, 1)}
	if err := m.loadPack(ctx); err != nil {
		return nil, nil, err
	}
	base, err := m.read(ctx, m.pack)
	if err != nil {
		return nil, nil, err
	}
	e, err := m.prepare(ctx, base)
	return m, e, err
}

// Read returns the rules in files together with those in extra directories and .zip files.
func Read(files fs.FS, extra ...string) (sigma.Set, error) {
	set, err := sigma.ReadFS(files)
	if err != nil {
		return set, err
	}
	for _, p := range extra {
		var skipped []error
		if set, skipped, err = sigma.ReadExtra(set, p, nil); err != nil {
			return set, err
		}
		for _, s := range skipped {
			slog.Warn("extra rule left out", "from", p, "err", s)
		}
	}
	return set, nil
}

// Use sets the pipeline that receives later changes.
func (m *Manager) Use(p Pipeline) { m.pipe = p }

func (m *Manager) prepare(ctx context.Context, base sigma.Set) (*sigma.Engine, error) {
	if _, err := sigma.NewEngine(base.Rules, slices.Clone(base.Correlations)); err != nil {
		return nil, err
	}
	rules, err := m.st.CustomRules(ctx)
	if err != nil {
		return nil, err
	}
	custom, problems := map[string]sigma.Set{}, map[string]string{}
	pending := map[string]sigma.Set{}
	for _, c := range rules {
		set, err := parseOne(c.Source)
		if err != nil {
			problems[c.ID] = err.Error()
			continue
		}
		pending[c.ID] = set
	}
	// Custom rules may refer to each other, so keep trying while any of them can be added.
	for again := true; again; {
		again = false
		for _, id := range slices.Sorted(maps.Keys(pending)) {
			custom[id] = pending[id]
			if _, err := link(base, custom); err != nil {
				delete(custom, id)
				problems[id] = err.Error()
				continue
			}
			delete(pending, id)
			delete(problems, id)
			again = true
		}
	}
	for id, p := range problems {
		slog.Error("custom rule is not in effect", "id", id, "err", p)
	}
	e, err := link(base, custom)
	if err != nil {
		return nil, err
	}
	if err := m.disable(ctx, e); err != nil {
		return nil, err
	}
	m.base, m.custom, m.problems = base, custom, problems
	return e, nil
}

func (m *Manager) disable(ctx context.Context, e *sigma.Engine) error {
	off, err := m.st.DisabledRules(ctx)
	if err != nil {
		return err
	}
	ids := map[string]bool{}
	for id := range off {
		ids[id] = true
	}
	e.Disable(ids)
	return nil
}

func link(base sigma.Set, custom map[string]sigma.Set) (*sigma.Engine, error) {
	all := base
	for _, id := range slices.Sorted(maps.Keys(custom)) {
		all = all.Add(custom[id])
	}
	return sigma.NewEngine(all.Rules, all.Correlations)
}

// parseOne accepts exactly one document, so that a rule in the list is one rule in the editor.
func parseOne(text string) (sigma.Set, error) {
	set, err := sigma.ParseAll("custom", strings.NewReader(text))
	if err != nil {
		return set, err
	}
	if len(set.IDs()) != 1 {
		return set, errors.New("write exactly one rule")
	}
	return set, nil
}

// Reload reads the rule files again and keeps the current rules if any of them is invalid.
func (m *Manager) Reload(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	base, err := m.read(ctx, m.pack)
	if err != nil {
		return err
	}
	e, err := m.prepare(ctx, base)
	if err != nil {
		return err
	}
	m.pipe.SetDetector(detect.Replace(m.pipe.Detector(), e))
	return nil
}

// Draft compiles a rule together with all others without putting it into effect. replaces
// names the custom rule being edited, or is empty for a new one.
func (m *Manager) Draft(text, replaces string) (id string, e *sigma.Engine, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, _, e, err = m.draft(text, replaces)
	return id, e, err
}

func (m *Manager) draft(text, replaces string) (string, map[string]sigma.Set, *sigma.Engine, error) {
	set, err := parseOne(text)
	if err != nil {
		return "", nil, nil, invalid("%v", err)
	}
	id := set.IDs()[0]
	if len(id) > 128 || strings.ContainsFunc(id, func(r rune) bool { return r <= ' ' || r == '/' || r > '~' }) {
		return "", nil, nil, invalid("id must be at most 128 letters, digits or dashes")
	}
	if replaces != "" && id != replaces {
		return "", nil, nil, invalid("the id of an existing rule cannot change")
	}
	next := maps.Clone(m.custom)
	if _, exists := next[id]; exists && replaces == "" {
		return "", nil, nil, invalid("id %s is already used", id)
	}
	next[id] = set
	e, err := link(m.base, next)
	if err != nil {
		return "", nil, nil, invalid("%v", err)
	}
	return id, next, e, nil
}

// Save stores a custom rule and puts it into effect.
func (m *Manager) Save(ctx context.Context, text, replaces, by string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, next, e, err := m.draft(text, replaces)
	if err != nil {
		return "", err
	}
	if err := m.disable(ctx, e); err != nil {
		return "", err
	}
	if err := m.st.SaveCustomRule(ctx, store.CustomRule{ID: id, Source: text, UpdatedBy: by}); err != nil {
		return "", err
	}
	delete(m.problems, id)
	m.custom = next
	m.pipe.SetDetector(detect.Replace(m.pipe.Detector(), e))
	return id, nil
}

// Delete removes a custom rule unless another rule needs it.
func (m *Manager) Delete(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := maps.Clone(m.custom)
	delete(next, id)
	e, err := link(m.base, next)
	if err != nil {
		return invalid("another rule uses this one: %v", err)
	}
	if err := m.st.DeleteCustomRule(ctx, id); err != nil {
		return err
	}
	if err := m.disable(ctx, e); err != nil {
		return err
	}
	delete(m.problems, id)
	m.custom = next
	m.pipe.SetDetector(detect.Replace(m.pipe.Detector(), e))
	return nil
}

// SetEnabled switches any rule on or off.
func (m *Manager) SetEnabled(ctx context.Context, id string, on bool, by string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	all := m.base
	for _, set := range m.custom {
		all = all.Add(set)
	}
	if !slices.Contains(all.IDs(), id) {
		return store.ErrNotFound
	}
	e, err := link(m.base, m.custom)
	if err != nil {
		return err
	}
	if err := m.st.SetRuleEnabled(ctx, id, on, by); err != nil {
		return err
	}
	if err := m.disable(ctx, e); err != nil {
		return err
	}
	m.pipe.SetDetector(detect.Replace(m.pipe.Detector(), e))
	return nil
}

// Problems lists custom rules that are stored but not in effect, with the reason.
func (m *Manager) Problems() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return maps.Clone(m.problems)
}
