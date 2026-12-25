package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"yamori/internal/event"
	"yamori/internal/query"
	"yamori/internal/sigma"
	"yamori/internal/store"
)

const (
	maxExport  = 50_000
	exportTime = 2 * time.Minute
)

// table writes rows as CSV or as one JSON object per line.
type table struct {
	csv  *csv.Writer
	json *json.Encoder
}

// cell keeps a spreadsheet from running log content as a formula.
func cell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (t table) row(v any, cells ...string) error {
	if t.json != nil {
		return t.json.Encode(v)
	}
	for i := range cells {
		cells[i] = cell(cells[i])
	}
	return t.csv.Write(cells)
}

// export starts a download and writes it to the audit log. fill gets a context that ends in time.
func (s *Server) export(w http.ResponseWriter, r *http.Request, u store.User, what, detail string, head []string, fill func(context.Context, table) error) error {
	format := r.URL.Query().Get("format")
	if format != "csv" && format != "json" {
		return fail(http.StatusBadRequest, "format must be csv or json")
	}
	if err := s.store.Audit(r.Context(), u.Name, "export", what, detail, s.clientIP(r)); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), exportTime)
	defer cancel()
	h := w.Header()
	name := "yamori-" + what + "-" + time.Now().UTC().Format("20060102-150405")
	t := table{}
	if format == "csv" {
		h.Set("Content-Type", "text/csv; charset=utf-8")
		h.Set("Content-Disposition", `attachment; filename="`+name+`.csv"`)
		io.WriteString(w, "\uFEFF") // or Excel takes the text for another encoding
		t.csv = csv.NewWriter(w)
		t.csv.Write(head)
	} else {
		h.Set("Content-Type", "application/x-ndjson")
		h.Set("Content-Disposition", `attachment; filename="`+name+`.jsonl"`)
		t.json = json.NewEncoder(w)
		t.json.SetEscapeHTML(false)
	}
	if err := fill(ctx, t); err != nil {
		panic(http.ErrAbortHandler) // the browser reports a broken download instead of a complete one
	}
	if t.csv != nil {
		t.csv.Flush()
	}
	return nil
}

func (s *Server) exportEvents(w http.ResponseWriter, r *http.Request, u store.User) error {
	from, to, err := window(r)
	if err != nil {
		return err
	}
	q := r.URL.Query().Get("q")
	f, err := query.Compile(q)
	if err != nil {
		return fail(http.StatusBadRequest, err.Error())
	}
	detail := q + " (" + from.UTC().Format(time.RFC3339) + " to " + to.UTC().Format(time.RFC3339) + ")"
	return s.export(w, r, u, "events", detail, []string{"time", "machine", "product", "service", "category", "source", "account", "message", "fields"}, func(ctx context.Context, t table) error {
		cursor := ""
		for n := 0; n < maxExport; {
			evs, next, err := s.store.Events(ctx, store.Search{Filter: f, From: from, To: to, Cursor: cursor, Limit: 1000})
			if err != nil {
				return err
			}
			for _, e := range evs {
				if err := t.row(e, eventCells(e)...); err != nil {
					return err
				}
			}
			if n += len(evs); next == "" {
				return nil
			}
			cursor = next
		}
		return nil
	})
}

func eventCells(e *event.Event) []string {
	b, _ := json.Marshal(e.Fields)
	return []string{e.Time.Format(time.RFC3339Nano), e.Host, e.Source.Product, e.Source.Service, e.Source.Category, sigma.Text(e.Fields["src_ip"]), sigma.Text(e.Fields["user"]), e.Message, string(b)}
}

func (s *Server) exportAlerts(w http.ResponseWriter, r *http.Request, u store.User) error {
	aq, err := alertQuery(r)
	if err != nil {
		return err
	}
	aq.Limit, aq.Fold = maxExport, false
	q := r.URL.Query()
	q.Del("format")
	return s.export(w, r, u, "alerts", q.Encode(), []string{"first_seen", "last_seen", "level", "title", "status", "assignee", "source", "account", "machine", "events", "tags", "id"}, func(ctx context.Context, t table) error {
		as, err := s.store.Alerts(ctx, aq)
		if err != nil {
			return err
		}
		for _, a := range as {
			host := a.Entity["host"]
			if host == "" {
				host = a.Host
			}
			if err := t.row(a, a.FirstSeen.Format(time.RFC3339), a.LastSeen.Format(time.RFC3339), a.Level, a.Title, a.Status, a.Assignee, a.Entity["src_ip"], a.Entity["user"], host, strconv.Itoa(a.Count), strings.Join(a.Tags, " "), a.ID); err != nil {
				return err
			}
		}
		return nil
	})
}
