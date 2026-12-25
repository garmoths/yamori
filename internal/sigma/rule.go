// Package sigma compiles and evaluates Sigma detection rules (https://sigmahq.io).
package sigma

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"path/filepath"
	"yamori/internal/event"
)

// Rule is a compiled detection.
type Rule struct {
	ID             string          `json:"id"`
	Title          string          `json:"title"`
	Name           string          `json:"name,omitempty"`
	Description    string          `json:"description,omitempty"`
	Status         string          `json:"status,omitempty"`
	Level          string          `json:"level"`
	Tags           []string        `json:"tags,omitempty"`
	FalsePositives []string        `json:"falsepositives,omitempty"`
	LogSource      event.LogSource `json:"logsource"`
	Source         string          `json:"source"`
	Pack           string          `json:"pack,omitempty"` // the file or directory of extra rules it came from
	Text           string          `json:"-"`              // the YAML it was read from

	expr node
}

type rawRule struct {
	ID             string               `yaml:"id"`
	Title          string               `yaml:"title"`
	Name           string               `yaml:"name"`
	Description    string               `yaml:"description"`
	Status         string               `yaml:"status"`
	Level          string               `yaml:"level"`
	Tags           []string             `yaml:"tags"`
	FalsePositives []string             `yaml:"falsepositives"`
	LogSource      event.LogSource      `yaml:"logsource"`
	Detection      map[string]yaml.Node `yaml:"detection"`
}

// canonicalTags gives each ATT&CK tactic one spelling. Rules write them with dashes or
// underscores, and newer ones use the two tactics that defense evasion was split into.
func canonicalTags(tags []string) []string {
	var out []string
	for _, t := range tags {
		t = strings.ToLower(t)
		if name, ok := strings.CutPrefix(t, "attack."); ok {
			t = "attack." + strings.ReplaceAll(name, "-", "_")
		}
		if t == "attack.stealth" || t == "attack.defense_impairment" {
			t = "attack.defense_evasion"
		}
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// Levels orders severities from least to most urgent.
var Levels = []string{"informational", "low", "medium", "high", "critical"}

func validLevel(l string) bool {
	for _, x := range Levels {
		if x == l {
			return true
		}
	}
	return false
}

// Parse compiles a single rule document.
func Parse(data []byte) (*Rule, error) {
	var raw rawRule
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	return compile(&raw)
}

func compile(raw *rawRule) (*Rule, error) {
	if raw.Title == "" || raw.ID == "" {
		return nil, errors.New("title and id are required")
	}
	if raw.Level == "" {
		raw.Level = "medium"
	}
	if !validLevel(raw.Level) {
		return nil, fmt.Errorf("invalid level %q", raw.Level)
	}
	r := &Rule{ID: raw.ID, Title: raw.Title, Name: raw.Name, Description: strings.TrimSpace(raw.Description),
		Status: raw.Status, Level: raw.Level, Tags: canonicalTags(raw.Tags), FalsePositives: raw.FalsePositives, LogSource: raw.LogSource}
	cond, ok := raw.Detection["condition"]
	if !ok {
		return nil, errors.New("detection has no condition")
	}
	sels := map[string]node{}
	for name, n := range raw.Detection {
		if name == "condition" {
			continue
		}
		if name == "timeframe" {
			return nil, errors.New("timeframe is not supported, use a correlation rule")
		}
		s, err := compileSelection(&n)
		if err != nil {
			return nil, fmt.Errorf("selection %s: %w", name, err)
		}
		sels[name] = s
	}
	conds := []*yaml.Node{&cond}
	if cond.Kind == yaml.SequenceNode {
		conds = cond.Content
	}
	var alts orNode
	for _, c := range conds {
		if c.Kind != yaml.ScalarNode {
			return nil, errors.New("condition must be a string")
		}
		n, err := parseCondition(c.Value, sels)
		if err != nil {
			return nil, err
		}
		alts = append(alts, n)
	}
	if len(alts) == 0 {
		return nil, errors.New("empty condition")
	}
	r.expr = alts
	return r, nil
}

func compileSelection(n *yaml.Node) (node, error) {
	n = target(n)
	switch n.Kind {
	case yaml.MappingNode:
		var and andNode
		for i := 0; i+1 < len(n.Content); i += 2 {
			f, err := compileField(n.Content[i].Value, n.Content[i+1])
			if err != nil {
				return nil, err
			}
			and = append(and, f)
		}
		if len(and) == 0 {
			return nil, errors.New("empty selection") // would match everything
		}
		return and, nil
	case yaml.SequenceNode:
		var or orNode
		for _, c := range n.Content {
			var k node
			var err error
			if c.Kind == yaml.ScalarNode {
				k = keywordNode{compilePattern("*"+c.Value+"*", false)}
			} else if k, err = compileSelection(c); err != nil {
				return nil, err
			}
			or = append(or, k)
		}
		if len(or) == 0 {
			return nil, errors.New("empty selection")
		}
		return or, nil
	case yaml.ScalarNode:
		if n.Value == "" {
			return nil, errors.New("empty selection")
		}
		return keywordNode{compilePattern("*"+n.Value+"*", false)}, nil
	}
	return nil, errors.New("unsupported selection type")
}

// Match evaluates the detection only; log source routing is the engine's job.
func (r *Rule) Match(ev *event.Event) bool {
	return r.expr.eval(&ctx{ev: ev, lower: map[string]string{}})
}

// Engine is an immutable, concurrency-safe set of rules indexed by log source.
type Engine struct {
	Rules        []*Rule
	Correlations []*Correlation
	index        map[event.LogSource]*bucket
	silent       map[string]bool
	disabled     map[string]bool
}

// Silent reports whether a rule only feeds correlations and raises no alert itself.
func (e *Engine) Silent(id string) bool { return e.silent[id] }

// Disable switches rules off. A correlation built on a disabled rule stays quiet too,
// because nothing feeds it. Call it before the engine is used.
func (e *Engine) Disable(ids map[string]bool) {
	e.disabled = ids
	e.index = buildIndex(e.Rules, ids)
}

// Disabled reports whether a rule or correlation is switched off.
func (e *Engine) Disabled(id string) bool { return e.disabled[id] }

// alias drops a name that only repeats the ID.
func alias(name, id string) string {
	if name == id {
		return ""
	}
	return name
}

// NewEngine indexes rules and rejects duplicate identifiers and dangling references.
func NewEngine(rules []*Rule, cors []*Correlation) (*Engine, error) {
	e := &Engine{Rules: rules, index: buildIndex(rules, nil), silent: map[string]bool{}}
	known := map[string]string{} // id or name -> id
	add := func(key, id, src string) error {
		if key == "" {
			return nil
		}
		if _, dup := known[key]; dup {
			return fmt.Errorf("%s: id or name %s is already used", src, key)
		}
		known[key] = id
		return nil
	}
	for _, r := range rules {
		if err := errors.Join(add(r.ID, r.ID, r.Source), add(alias(r.Name, r.ID), r.ID, r.Source)); err != nil {
			return nil, err
		}
	}
	cors = slices.Clone(cors) // linking fills in RuleIDs, and another engine may be using these
	for i, c := range cors {
		own := *c
		cors[i] = &own
	}
	byID := map[string]*Correlation{}
	for _, c := range cors {
		if err := errors.Join(add(c.ID, c.ID, c.Source), add(alias(c.Name, c.ID), c.ID, c.Source)); err != nil {
			return nil, err
		}
		byID[c.ID] = c
	}
	loud := map[string]bool{}
	for _, c := range cors {
		c.RuleIDs = nil
		for _, ref := range c.Refs {
			id, ok := known[ref]
			if !ok {
				return nil, fmt.Errorf("%s: unknown rule reference %q", c.Source, ref)
			}
			c.RuleIDs = append(c.RuleIDs, id)
			// Only plain rules are building blocks. A correlation that feeds another one is
			// a finding in its own right and keeps alerting.
			if byID[id] == nil {
				e.silent[id] = true
				loud[id] = loud[id] || c.Generate
			}
		}
	}
	for id := range loud {
		if loud[id] {
			delete(e.silent, id)
		}
	}
	// Order correlations so that each runs after the ones it depends on.
	const visiting, done = 1, 2
	state := map[string]int{}
	var visit func(c *Correlation) error
	visit = func(c *Correlation) error {
		switch state[c.ID] {
		case visiting:
			return fmt.Errorf("%s: correlation %s depends on itself", c.Source, c.ID)
		case done:
			return nil
		}
		state[c.ID] = visiting
		for _, id := range c.RuleIDs {
			if dep := byID[id]; dep != nil {
				if err := visit(dep); err != nil {
					return err
				}
			}
		}
		state[c.ID] = done
		e.Correlations = append(e.Correlations, c)
		return nil
	}
	for _, c := range cors {
		if err := visit(c); err != nil {
			return nil, err
		}
	}
	return e, nil
}

func lowerSource(l event.LogSource) event.LogSource {
	return event.LogSource{Product: strings.ToLower(l.Product), Service: strings.ToLower(l.Service), Category: strings.ToLower(l.Category)}
}

// broader names the categories whose rules also apply to a more specific one.
var broader = map[string][]string{"registry_add": {"registry_event"}, "registry_set": {"registry_event"}, "registry_delete": {"registry_event"}, "registry_rename": {"registry_event"},
	"ps_pipeline": {"ps_script", "ps_module"}}

// Match returns every rule that fires. A rule that leaves part of its log source empty
// applies to any value there, so at most eight index buckets are consulted.
func (e *Engine) Match(ev *event.Event) []*Rule {
	src := lowerSource(ev.Source)
	c := &ctx{ev: ev, lower: map[string]string{}}
	out := e.match(c, src, nil, false)
	for _, b := range broader[src.Category] {
		src.Category = b
		out = e.match(c, src, out, true)
	}
	return out
}

// match appends the rules that fire for one log source. With only, rules that do not name a
// category are left out, because they were asked already.
func (e *Engine) match(c *ctx, src event.LogSource, out []*Rule, only bool) []*Rule {
	for mask := range 8 {
		k := src
		if mask&1 != 0 {
			if k.Product == "" {
				continue
			}
			k.Product = ""
		}
		if mask&2 != 0 {
			if k.Service == "" {
				continue
			}
			k.Service = ""
		}
		if mask&4 != 0 {
			if k.Category == "" || only {
				continue
			}
			k.Category = ""
		}
		if b := e.index[k]; b != nil {
			out = b.match(c, out)
		}
	}
	return out
}

// Set is a list of rules that has not been linked into an Engine yet.
type Set struct {
	Rules        []*Rule
	Correlations []*Correlation
}

// Add returns the union of two sets.
func (s Set) Add(o Set) Set {
	return Set{append(slices.Clip(s.Rules), o.Rules...), append(slices.Clip(s.Correlations), o.Correlations...)}
}

// IDs lists the identifiers in the set.
func (s Set) IDs() []string {
	var out []string
	for _, r := range s.Rules {
		out = append(out, r.ID)
	}
	for _, c := range s.Correlations {
		out = append(out, c.ID)
	}
	return out
}

// ParseAll reads one or more YAML documents holding rules and correlations.
func ParseAll(source string, in io.Reader) (Set, error) {
	var set Set
	dec := yaml.NewDecoder(in)
	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
			return set, nil
		} else if err != nil {
			return set, err
		}
		if len(doc.Content) == 1 && doc.Content[0].Tag == "!!null" {
			continue // a trailing "---" yields an empty document
		}
		r, c, err := compileDoc(&doc)
		if err != nil {
			return set, err
		}
		var text strings.Builder
		enc := yaml.NewEncoder(&text)
		enc.SetIndent(2)
		if err := errors.Join(enc.Encode(&doc), enc.Close()); err != nil {
			return set, err
		}
		if r != nil {
			r.Source, r.Text = source, text.String()
			set.Rules = append(set.Rules, r)
		} else {
			c.Source, c.Text = source, text.String()
			set.Correlations = append(set.Correlations, c)
		}
	}
}

// ReadFS reads every .yml file below fsys. Any invalid file is an error: silently skipping
// one would leave a gap in detection.
func ReadFS(fsys fs.FS) (Set, error) {
	set, errs := readFS(fsys)
	return set, errors.Join(errs...)
}

// ReadExtra reads a directory or .zip file with rules by other people and adds them to base.
// Their files change without our doing, so one that does not fit is reported and left out
// instead of stopping the server.
func ReadExtra(base Set, file string, keep func(*Rule) bool) (Set, []error, error) {
	info, err := os.Stat(file)
	if err != nil {
		return base, nil, err
	}
	fsys := os.DirFS(file)
	if !info.IsDir() {
		z, err := zip.OpenReader(file)
		if err != nil {
			return base, nil, fmt.Errorf("%s: %w", file, err)
		}
		defer z.Close()
		fsys = z
	}
	more, skipped := readFS(fsys)
	if len(more.Rules)+len(more.Correlations) == 0 {
		return base, skipped, fmt.Errorf("%s holds no usable rules", file)
	}
	used := map[string]bool{}
	for _, id := range append(base.IDs(), base.names()...) {
		used[id] = true
	}
	fresh := func(id, name, src string) bool {
		if used[id] || name != "" && used[name] {
			skipped = append(skipped, fmt.Errorf("%s: id or name is already used", src))
			return false
		}
		used[id], used[name] = true, name != ""
		return true
	}
	out := Set{slices.Clone(base.Rules), slices.Clone(base.Correlations)}
	for _, r := range more.Rules {
		if keep != nil && !keep(r) {
			continue
		}
		if r.Pack = path.Base(filepath.ToSlash(file)); fresh(r.ID, r.Name, r.Source) {
			out.Rules = append(out.Rules, r)
		}
	}
	for _, c := range more.Correlations {
		if c.Pack = path.Base(filepath.ToSlash(file)); fresh(c.ID, c.Name, c.Source) {
			out.Correlations = append(out.Correlations, c)
		}
	}
	// A correlation may refer to a rule that was left out.
	for {
		known, n := map[string]bool{}, len(out.Correlations)
		for _, id := range append(out.IDs(), out.names()...) {
			known[id] = true
		}
		out.Correlations = slices.DeleteFunc(out.Correlations, func(c *Correlation) bool {
			gone := slices.ContainsFunc(c.Refs, func(ref string) bool { return !known[ref] })
			if gone {
				skipped = append(skipped, fmt.Errorf("%s: refers to a rule that is missing", c.Source))
			}
			return gone
		})
		if len(out.Correlations) == n {
			return out, skipped, nil
		}
	}
}

func (s Set) names() []string {
	var out []string
	for _, r := range s.Rules {
		if r.Name != "" {
			out = append(out, r.Name)
		}
	}
	for _, c := range s.Correlations {
		if c.Name != "" {
			out = append(out, c.Name)
		}
	}
	return out
}

func readFS(fsys fs.FS) (Set, []error) {
	var set Set
	var errs []error
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ext := path.Ext(p); d.IsDir() || (ext != ".yml" && ext != ".yaml") {
			return nil
		}
		f, err := fsys.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		one, err := ParseAll(p, f)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p, err))
		}
		set = set.Add(one)
		return nil
	})
	if err != nil {
		errs = append(errs, err)
	}
	return set, errs
}

// LoadFS reads and links a rule directory.
func LoadFS(fsys fs.FS) (*Engine, error) {
	set, err := ReadFS(fsys)
	if err != nil {
		return nil, err
	}
	return NewEngine(set.Rules, set.Correlations)
}

func compileDoc(doc *yaml.Node) (*Rule, *Correlation, error) {
	var probe struct {
		Correlation *yaml.Node `yaml:"correlation"`
	}
	if err := doc.Decode(&probe); err != nil {
		return nil, nil, err
	}
	if probe.Correlation != nil {
		c, err := compileCorrelation(doc)
		return nil, c, err
	}
	var raw rawRule
	if err := doc.Decode(&raw); err != nil {
		return nil, nil, err
	}
	r, err := compile(&raw)
	return r, nil, err
}

// Description returns what a rule or correlation says about itself.
func (e *Engine) Description(id string) string {
	for _, r := range e.Rules {
		if r.ID == id {
			return r.Description
		}
	}
	for _, c := range e.Correlations {
		if c.ID == id {
			return c.Description
		}
	}
	return ""
}
