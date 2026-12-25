package api

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"yamori/internal/incident"
	"yamori/internal/query"
	"yamori/internal/risk"
	"yamori/internal/sigma"
	"yamori/internal/store"
)

const (
	incidentAlerts = 5000
	riskAlerts     = 20_000
	riskWindow     = 30 * 24 * time.Hour
)

func alertQuery(r *http.Request) (store.AlertQuery, error) {
	q := r.URL.Query()
	aq := store.AlertQuery{Status: q.Get("status"), Level: q.Get("level"), Rule: q.Get("rule"),
		Assignee: q.Get("assignee"), Text: q.Get("q"), Limit: limit(r, 200, 5000), Urgent: q.Get("sort") == "urgent", Fold: q.Get("fold") == "1"}
	if len(aq.Text) > 200 {
		return aq, fail(http.StatusBadRequest, "search text is too long")
	}
	if st := aq.Status; st != "" && st != "active" && !slices.Contains(store.AlertStatuses, st) {
		return aq, fail(http.StatusBadRequest, "status must be active, "+strings.Join(store.AlertStatuses, ", "))
	}
	if aq.Level != "" && !slices.Contains(sigma.Levels, aq.Level) {
		return aq, fail(http.StatusBadRequest, "level must be one of "+strings.Join(sigma.Levels, ", "))
	}
	if q.Get("from") != "" || q.Get("to") != "" {
		var err error
		if aq.From, aq.To, err = window(r); err != nil {
			return aq, err
		}
	}
	return aq, nil
}

func (s *Server) alerts(w http.ResponseWriter, r *http.Request, _ store.User) error {
	aq, err := alertQuery(r)
	if err != nil {
		return err
	}
	as, err := s.store.Alerts(r.Context(), aq)
	if err != nil {
		return err
	}
	return send(w, r, map[string]any{"alerts": as, "truncated": len(as) == aq.Limit})
}

func (s *Server) alert(w http.ResponseWriter, r *http.Request, _ store.User) error {
	a, err := s.store.Alert(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	evs, err := s.store.EventsByID(r.Context(), a.EventIDs)
	if err != nil {
		return err
	}
	history, err := s.store.History(r.Context(), []string{a.ID})
	if err != nil {
		return err
	}
	return reply(w, http.StatusOK, map[string]any{"alert": a, "events": evs, "history": history, "description": s.pipe.Detector().Engine().Description(a.RuleID)})
}

// updateAlerts changes one alert, a selection or a whole incident.
func (s *Server) updateAlerts(w http.ResponseWriter, r *http.Request, u store.User) error {
	var in struct {
		IDs      []string `json:"ids"`
		Status   *string  `json:"status"`
		Assignee *string  `json:"assignee"`
		Comment  string   `json:"comment"`
	}
	if err := body(w, r, &in); err != nil {
		return err
	}
	in.Comment = strings.TrimSpace(in.Comment)
	if len(in.IDs) == 0 || len(in.IDs) > 1000 || len(in.Comment) > 4000 {
		return fail(http.StatusBadRequest, "1 to 1000 alerts and a comment of up to 4000 characters are allowed")
	}
	if in.Status == nil && in.Assignee == nil && in.Comment == "" {
		return fail(http.StatusBadRequest, "nothing to change")
	}
	if in.Status != nil && !slices.Contains(store.AlertStatuses, *in.Status) {
		return fail(http.StatusBadRequest, "invalid status")
	}
	var detail []string
	if in.Status != nil {
		detail = append(detail, "status="+*in.Status)
	}
	if in.Assignee != nil {
		if *in.Assignee != "" {
			who, err := s.store.UserByName(r.Context(), *in.Assignee)
			if errors.Is(err, store.ErrNotFound) || err == nil && who.Disabled {
				return fail(http.StatusBadRequest, "there is no such user")
			} else if err != nil {
				return err
			}
			*in.Assignee = who.Name
		}
		detail = append(detail, "assignee="+cmp.Or(*in.Assignee, "none"))
	}
	if in.Comment != "" {
		detail = append(detail, "comment")
	}
	if err := s.store.UpdateAlerts(r.Context(), in.IDs, store.Change{Status: in.Status, Assignee: in.Assignee, Comment: in.Comment}, u.Name); err != nil {
		return err
	}
	if in.Status != nil && (*in.Status == "resolved" || *in.Status == "false_positive") {
		s.pipe.Detector().Forget(in.IDs)
	}
	target := in.IDs[0]
	if n := len(in.IDs); n > 1 {
		target += " and " + strconv.Itoa(n-1) + " more"
	}
	if err := s.store.Audit(r.Context(), u.Name, "alert.update", target, strings.Join(detail, ", "), s.clientIP(r)); err != nil {
		return err
	}
	return reply(w, http.StatusOK, struct{}{})
}

func (s *Server) incidents(w http.ResponseWriter, r *http.Request, _ store.User) error {
	from, _, err := window(r)
	if err != nil {
		return err
	}
	as, err := s.store.Alerts(r.Context(), store.AlertQuery{From: from, Limit: incidentAlerts})
	if err != nil {
		return err
	}
	list := incident.Group(as)
	if r.URL.Query().Get("count") == "1" { // for the menu, which asks after every new alert
		n := 0
		for _, i := range list {
			if slices.ContainsFunc(i.Alerts, func(a store.StoredAlert) bool { return a.Status == "open" }) {
				n++
			}
		}
		return reply(w, http.StatusOK, map[string]int{"open": n})
	}
	for _, i := range list {
		for k := range i.Alerts {
			i.Alerts[k].EventIDs = nil // only the page of one alert shows its events
		}
	}
	return send(w, r, map[string]any{"incidents": list, "stages": incident.Stages, "truncated": len(as) == incidentAlerts})
}

// incident returns the incident that contains an alert, so a link keeps working when an
// older alert joins later.
func (s *Server) incident(w http.ResponseWriter, r *http.Request, _ store.User) error {
	a, err := s.store.Alert(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	const around = 3 * 24 * time.Hour
	as, err := s.store.Alerts(r.Context(), store.AlertQuery{From: a.FirstSeen.Add(-around), To: a.LastSeen.Add(around), Limit: incidentAlerts})
	if err != nil {
		return err
	}
	for _, in := range incident.Group(as) {
		if !slices.ContainsFunc(in.Alerts, func(x store.StoredAlert) bool { return x.ID == a.ID }) {
			continue
		}
		ids := make([]string, len(in.Alerts))
		for i, x := range in.Alerts {
			ids[i] = x.ID
		}
		history, err := s.store.History(r.Context(), ids)
		if err != nil {
			return err
		}
		return reply(w, http.StatusOK, map[string]any{"incident": in, "stages": incident.Stages, "history": history})
	}
	return store.ErrNotFound
}

// people lists who alerts can be assigned to. The full user list is for admins only.
func (s *Server) people(w http.ResponseWriter, r *http.Request, _ store.User) error {
	us, err := s.store.Users(r.Context())
	if err != nil {
		return err
	}
	names := []string{}
	for _, u := range us {
		if !u.Disabled {
			names = append(names, u.Name)
		}
	}
	return reply(w, http.StatusOK, map[string]any{"people": names})
}

func (s *Server) recentAlerts(ctx context.Context) ([]store.StoredAlert, error) {
	return s.store.Alerts(ctx, store.AlertQuery{From: time.Now().Add(-riskWindow), Limit: riskAlerts})
}

func (s *Server) assets(w http.ResponseWriter, r *http.Request, _ store.User) error {
	kind := r.URL.Query().Get("kind")
	if kind != risk.Host && kind != risk.Account && kind != risk.Address {
		return fail(http.StatusBadRequest, "kind must be host, account or address")
	}
	as, err := s.recentAlerts(r.Context())
	if err != nil {
		return err
	}
	out := risk.Rank(kind, as, time.Now())
	products := map[string]string{}
	if kind == risk.Host { // machines without alerts belong in the inventory too
		hosts, err := s.store.Hosts(r.Context())
		if err != nil {
			return err
		}
		at := map[string]int{}
		for i, e := range out {
			at[strings.ToLower(e.Name)] = i
		}
		for _, h := range hosts {
			i, ok := at[strings.ToLower(h.Name)]
			if !ok {
				out = append(out, risk.Entity{Kind: kind, Name: h.Name, Reasons: []risk.Reason{}})
				i = len(out) - 1
			}
			out[i].Events, out[i].FirstSeen, out[i].LastSeen = h.Events, h.FirstSeen, h.LastSeen
			products[out[i].Name] = h.Product
		}
	}
	total := len(out)
	return reply(w, http.StatusOK, map[string]any{"assets": out[:min(total, 500)], "total": total, "products": products})
}

func (s *Server) asset(w http.ResponseWriter, r *http.Request, _ store.User) error {
	kind, name := r.PathValue("kind"), r.URL.Query().Get("name")
	as, err := s.recentAlerts(r.Context())
	if err != nil {
		return err
	}
	var own []store.StoredAlert
	for i := range as {
		if v := risk.Of(&as[i])[kind]; v != "" && strings.EqualFold(v, name) {
			own = append(own, as[i])
		}
	}
	e := risk.Entity{Kind: kind, Name: name, Reasons: []risk.Reason{}}
	if ranked := risk.Rank(kind, own, time.Now()); len(ranked) > 0 {
		e = ranked[0]
	}
	product := ""
	if kind == risk.Host {
		hosts, err := s.store.Hosts(r.Context())
		if err != nil {
			return err
		}
		if i := slices.IndexFunc(hosts, func(h store.HostRecord) bool { return strings.EqualFold(h.Name, name) }); i >= 0 {
			h := hosts[i]
			e.Name, e.Events, e.FirstSeen, e.LastSeen, product = h.Name, h.Events, h.FirstSeen, h.LastSeen, h.Product
		}
	}
	if e.FirstSeen.IsZero() {
		return store.ErrNotFound
	}
	if own == nil {
		own = []store.StoredAlert{}
	}
	return reply(w, http.StatusOK, map[string]any{"asset": e, "product": product, "alerts": own[:min(len(own), 200)], "incidents": len(incident.Group(own))})
}

// summary counts the events that match a search over time and by common fields.
func (s *Server) summary(w http.ResponseWriter, r *http.Request, _ store.User) error {
	from, to, err := window(r)
	if err != nil {
		return err
	}
	f, err := query.Compile(r.URL.Query().Get("q"))
	if err != nil {
		return fail(http.StatusBadRequest, err.Error())
	}
	ctx, cancel := context.WithTimeout(r.Context(), requestTime)
	defer cancel()
	sum, err := s.store.Summarize(ctx, f, from, to, 60, requestTime/2)
	if err != nil {
		return errors.Join(err, ctx.Err())
	}
	return reply(w, http.StatusOK, map[string]any{"summary": sum, "from": from, "to": to})
}

func (s *Server) searches(w http.ResponseWriter, r *http.Request, _ store.User) error {
	xs, err := s.store.SavedSearches(r.Context())
	if err != nil {
		return err
	}
	return reply(w, http.StatusOK, map[string]any{"searches": xs})
}

func (s *Server) saveSearch(w http.ResponseWriter, r *http.Request, u store.User) error {
	var in struct{ Name, Query string }
	if err := body(w, r, &in); err != nil {
		return err
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 80 {
		return fail(http.StatusBadRequest, "a name of up to 80 characters is required")
	}
	if _, err := query.Compile(in.Query); err != nil {
		return fail(http.StatusBadRequest, err.Error())
	}
	if err := errors.Join(s.store.SaveSearch(r.Context(), store.SavedSearch{Name: in.Name, Query: in.Query, CreatedBy: u.Name}),
		s.store.Audit(r.Context(), u.Name, "search.save", in.Name, in.Query, s.clientIP(r))); err != nil {
		return err
	}
	return reply(w, http.StatusCreated, struct{}{})
}

func (s *Server) deleteSearch(w http.ResponseWriter, r *http.Request, u store.User) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	name, err := s.store.NameOf(r.Context(), "search", id)
	if err != nil {
		return err
	}
	if err := s.store.DeleteSearch(r.Context(), id); err != nil {
		return err
	}
	if err := s.store.Audit(r.Context(), u.Name, "search.delete", name, "", s.clientIP(r)); err != nil {
		return err
	}
	return reply(w, http.StatusOK, struct{}{})
}
