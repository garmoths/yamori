package api

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"nazar/internal/detect"
	"nazar/internal/event"
	"nazar/internal/query"
	"nazar/internal/ruleset"
	"nazar/internal/sigma"
	"nazar/internal/store"
)

// ruleInfo is what the rule list shows for a rule or correlation.
type ruleInfo struct {
	ID             string           `json:"id"`
	Title          string           `json:"title"`
	Name           string           `json:"name,omitempty"`
	Description    string           `json:"description,omitempty"`
	Level          string           `json:"level"`
	Tags           []string         `json:"tags"`
	FalsePositives []string         `json:"falsepositives,omitempty"`
	LogSource      *event.LogSource `json:"logsource,omitempty"`
	Correlation    string           `json:"correlation,omitempty"` // its type
	Uses           []string         `json:"uses,omitempty"`
	Source         string           `json:"source"`
	Pack           string           `json:"pack,omitempty"` // extra rules it belongs to
	Custom         bool             `json:"custom"`
	Enabled        bool             `json:"enabled"`
	DisabledBy     string           `json:"disabled_by,omitempty"`
	Quiet          bool             `json:"quiet"` // only feeds correlations
	Hits           int              `json:"hits"`  // alerts in the last 30 days
	Problem        string           `json:"problem,omitempty"`
}

func (s *Server) rules(w http.ResponseWriter, r *http.Request, _ store.User) error {
	e := s.pipe.Detector().Engine()
	hits, err := s.store.RuleHits(r.Context(), time.Now().Add(-riskWindow))
	if err != nil {
		return err
	}
	off, err := s.store.DisabledRules(r.Context())
	if err != nil {
		return err
	}
	custom, err := s.store.CustomRules(r.Context())
	if err != nil {
		return err
	}
	mine := map[string]bool{}
	for _, c := range custom {
		mine[c.ID] = true
	}
	out := make([]ruleInfo, 0, len(e.Rules)+len(e.Correlations))
	add := func(x ruleInfo) {
		x.Custom, x.Enabled, x.DisabledBy, x.Quiet, x.Hits = mine[x.ID], !e.Disabled(x.ID), off[x.ID], e.Silent(x.ID), hits[x.ID]
		if x.Tags == nil {
			x.Tags = []string{}
		}
		out = append(out, x)
	}
	for _, x := range e.Rules {
		add(ruleInfo{ID: x.ID, Title: x.Title, Name: x.Name, Description: x.Description, Level: x.Level, Tags: x.Tags,
			FalsePositives: x.FalsePositives, LogSource: &x.LogSource, Source: x.Source, Pack: x.Pack})
	}
	for _, x := range e.Correlations {
		add(ruleInfo{ID: x.ID, Title: x.Title, Name: x.Name, Description: x.Description, Level: x.Level, Tags: x.Tags,
			Correlation: x.Type, Uses: x.RuleIDs, Source: x.Source, Pack: x.Pack})
	}
	for id, p := range s.manager.Problems() {
		out = append(out, ruleInfo{ID: id, Title: id, Level: "informational", Tags: []string{}, Source: "custom", Custom: true, Problem: p})
	}
	// Thousands of rules make megabytes of text. Compressing is safe here, because nothing in
	// the list is both secret and chosen by an attacker.
	w.Header().Add("Vary", "Accept-Encoding")
	if len(out) < 200 || !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		return reply(w, http.StatusOK, map[string]any{"rules": out})
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Encoding", "gzip")
	gz, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
	json.NewEncoder(gz).Encode(map[string]any{"rules": out})
	gz.Close()
	return nil
}

// rule returns the text of one rule: as written for a custom one, normalized for the others.
func (s *Server) rule(w http.ResponseWriter, r *http.Request, _ store.User) error {
	id := r.PathValue("id")
	custom, err := s.store.CustomRules(r.Context())
	if err != nil {
		return err
	}
	if i := slices.IndexFunc(custom, func(c store.CustomRule) bool { return c.ID == id }); i >= 0 {
		return reply(w, http.StatusOK, map[string]any{"text": custom[i].Source, "custom": true, "updated_by": custom[i].UpdatedBy, "updated": custom[i].Updated})
	}
	e := s.pipe.Detector().Engine()
	for _, x := range e.Rules {
		if x.ID == id {
			return reply(w, http.StatusOK, map[string]any{"text": x.Text, "custom": false})
		}
	}
	for _, x := range e.Correlations {
		if x.ID == id {
			return reply(w, http.StatusOK, map[string]any{"text": x.Text, "custom": false})
		}
	}
	return store.ErrNotFound
}

type ruleInput struct {
	Rule string `json:"rule"`
	ID   string `json:"id"` // the custom rule being edited, empty for a new one
}

func ruleError(err error) error {
	if errors.Is(err, ruleset.ErrInvalid) {
		return fail(http.StatusUnprocessableEntity, err.Error())
	}
	return err
}

func (s *Server) saveRule(w http.ResponseWriter, r *http.Request, u store.User) error {
	var in ruleInput
	if err := body(w, r, &in); err != nil {
		return err
	}
	id, err := s.manager.Save(r.Context(), in.Rule, in.ID, u.Name)
	if err != nil {
		return ruleError(err)
	}
	action := "rule.create"
	if in.ID != "" {
		action = "rule.update"
	}
	if err := s.store.Audit(r.Context(), u.Name, action, id, "", s.clientIP(r)); err != nil {
		return err
	}
	return reply(w, http.StatusOK, map[string]string{"id": id})
}

func (s *Server) deleteRule(w http.ResponseWriter, r *http.Request, u store.User) error {
	id := r.PathValue("id")
	if err := s.manager.Delete(r.Context(), id); err != nil {
		return ruleError(err)
	}
	if err := s.store.Audit(r.Context(), u.Name, "rule.delete", id, "", s.clientIP(r)); err != nil {
		return err
	}
	return reply(w, http.StatusOK, struct{}{})
}

func (s *Server) switchRule(w http.ResponseWriter, r *http.Request, u store.User) error {
	var in struct{ Enabled bool }
	if err := body(w, r, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	if err := s.manager.SetEnabled(r.Context(), id, in.Enabled, u.Name); err != nil {
		return err
	}
	action := "rule.disable"
	if in.Enabled {
		action = "rule.enable"
	}
	if err := s.store.Audit(r.Context(), u.Name, action, id, "", s.clientIP(r)); err != nil {
		return err
	}
	return reply(w, http.StatusOK, struct{}{})
}

const backtestEvents = 50_000

// testRule compiles a draft and replays stored events through it without raising alerts. For
// a rule it counts matching events, for a correlation the alerts it would have raised.
func (s *Server) testRule(w http.ResponseWriter, r *http.Request, _ store.User) error {
	var in ruleInput
	if err := body(w, r, &in); err != nil {
		return err
	}
	id, all, err := s.manager.Draft(in.Rule, in.ID)
	if err != nil {
		return ruleError(err)
	}
	from, to, err := window(r)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), requestTime)
	defer cancel()
	correlation := slices.ContainsFunc(all.Correlations, func(c *sigma.Correlation) bool { return c.ID == id })
	var single *sigma.Engine
	for _, x := range all.Rules {
		if x.ID == id {
			if single, err = sigma.NewEngine([]*sigma.Rule{x}, nil); err != nil {
				return err
			}
		}
	}
	scanned, matched, cursor := 0, 0, ""
	samples, kept := []*event.Event{}, []*event.Event{}
	for scanned < backtestEvents {
		page, next, err := s.store.Events(ctx, store.Search{Filter: query.Filter{SQL: "1"}, From: from, To: to, Cursor: cursor, Limit: 5000})
		if err != nil {
			return errors.Join(err, ctx.Err())
		}
		scanned += len(page)
		if correlation {
			kept = append(kept, page...)
		} else {
			for _, ev := range page {
				if len(single.Match(ev)) > 0 {
					if matched++; len(samples) < 20 {
						samples = append(samples, ev)
					}
				}
			}
		}
		if cursor = next; cursor == "" {
			break
		}
	}
	alerts := []detect.Alert{}
	if correlation { // counting over time only works from old to new
		d := detect.New(all)
		for i, ev := range slices.Backward(kept) {
			if i%1000 == 0 && ctx.Err() != nil {
				return ctx.Err()
			}
			for _, a := range d.Process(ev) {
				if a.RuleID == id {
					if matched++; len(alerts) < 20 {
						alerts = append(alerts, a)
					}
				}
			}
		}
	}
	return reply(w, http.StatusOK, map[string]any{"id": id, "correlation": correlation, "scanned": scanned, "matched": matched,
		"truncated": cursor != "", "samples": samples, "alerts": alerts})
}
