package api

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"

	"yamori/internal/detect"
	"yamori/internal/event"
	"yamori/internal/ruleset"
	"yamori/internal/sigma"
	"yamori/internal/store"
)

func (s *Server) packs(w http.ResponseWriter, r *http.Request, _ store.User) error {
	return reply(w, http.StatusOK, s.manager.Packs())
}

func packError(err error) error {
	if errors.Is(err, ruleset.ErrDownload) {
		return fail(http.StatusBadGateway, err.Error())
	}
	return ruleError(err)
}

func (s *Server) usePack(w http.ResponseWriter, r *http.Request, u store.User) error {
	var in struct {
		Pack string
		Off  []string
	}
	if err := body(w, r, &in); err != nil {
		return err
	}
	if err := s.manager.UsePack(r.Context(), in.Pack, u.Name, in.Off...); err != nil {
		return packError(err)
	}
	if err := s.store.Audit(r.Context(), u.Name, "rules.pack", in.Pack, "", s.clientIP(r)); err != nil {
		return err
	}
	for _, id := range in.Off {
		if err := s.store.Audit(r.Context(), u.Name, "rule.disable", id, "", s.clientIP(r)); err != nil {
			return err
		}
	}
	return s.packs(w, r, u)
}

// packHit is a rule that raises more alerts with the other pack.
type packHit struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Level string `json:"level"`
	Count int    `json:"count"`
}

// testPack replays stored events with the rules in use and with those of another pack, so that
// an administrator knows how many more alerts to expect before switching.
func (s *Server) testPack(w http.ResponseWriter, r *http.Request, _ store.User) error {
	var in struct{ Pack string }
	if err := body(w, r, &in); err != nil {
		return err
	}
	from, to, err := window(r)
	if err != nil {
		return err
	}
	next, err := s.manager.TryPack(r.Context(), in.Pack) // may download, which takes its own time
	if err != nil {
		return packError(err)
	}
	ctx, cancel := context.WithTimeout(r.Context(), requestTime)
	defer cancel()
	var kept []*event.Event
	scanned, truncated, err := s.newest(ctx, from, to, func(page []*event.Event) { kept = append(kept, page...) })
	if err != nil {
		return err
	}
	now, _, err := replay(ctx, s.pipe.Detector().Engine(), kept)
	if err != nil {
		return err
	}
	then, rules, err := replay(ctx, next, kept)
	if err != nil {
		return err
	}
	sum := func(m map[string]int) (n int) {
		for _, c := range m {
			n += c
		}
		return n
	}
	top := []packHit{}
	for id, n := range then {
		if more := n - now[id]; more > 0 {
			top = append(top, packHit{id, rules[id].Title, rules[id].Level, more})
		}
	}
	slices.SortFunc(top, func(a, b packHit) int { return cmp.Or(b.Count-a.Count, cmp.Compare(a.Title, b.Title)) })
	out := map[string]any{"scanned": scanned, "truncated": truncated, "now": sum(now), "then": sum(then), "top": top[:min(5, len(top))]}
	if len(kept) > 0 {
		out["from"] = kept[len(kept)-1].Time
	}
	return reply(w, http.StatusOK, out)
}

// replay counts the alerts of each rule. Events come newest first, as they are read.
func replay(ctx context.Context, e *sigma.Engine, evs []*event.Event) (counts map[string]int, last map[string]detect.Alert, err error) {
	d, seen := detect.New(e), map[string]bool{}
	counts, last = map[string]int{}, map[string]detect.Alert{}
	for i, ev := range slices.Backward(evs) {
		if i%1000 == 0 && ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		for _, a := range d.Process(ev) {
			if !seen[a.ID] {
				seen[a.ID] = true
				counts[a.RuleID]++
				last[a.RuleID] = a
			}
		}
	}
	return counts, last, nil
}
