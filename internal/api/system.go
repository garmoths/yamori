package api

import (
	"context"
	"log/slog"
	"net/http"
	"runtime"
	"time"

	"yamori/internal/build"
	"yamori/internal/disk"
	"yamori/internal/event"
	"yamori/internal/store"
)

// health says whether logs can be stored at the moment. Anyone may ask, so it gives no details.
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	state := "ok"
	if s.store.Ping(ctx) != nil {
		state = "database"
	} else if s.pipe.Broken() {
		state = "storage"
	}
	if state != "ok" {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	w.Write([]byte(state + "\n"))
}

// system describes the server itself, so that an administrator sees trouble before logs are lost.
func (s *Server) system(w http.ResponseWriter, r *http.Request, _ store.User) error {
	used, oldest, err := s.store.Usage(r.Context())
	if err != nil {
		return err
	}
	day, err := s.store.CountEvents(r.Context(), time.Now().Add(-24*time.Hour))
	if err != nil {
		return err
	}
	saved, err := s.store.Setting(r.Context(), store.LastBackup)
	if err != nil {
		return err
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	free, total, _ := disk.Space(s.store.Dir()) // both 0 where this is not known
	d := s.pipe.Detector().Engine()
	out := map[string]any{"version": build.Number, "commit": build.Commit(), "platform": runtime.GOOS + "/" + runtime.GOARCH, "started": s.started.UTC(),
		"memory": m.Sys - m.HeapReleased, "used": used, "limit": s.cfg.MaxBytes, "retention_days": int(s.cfg.Retention.Hours() / 24),
		"disk_free": free, "disk_total": total, "disk_low": disk.Low(free, total), "events_24h": day, "rules": len(d.Rules) + len(d.Correlations),
		"waiting": s.pipe.Depth(), "refused": s.pipe.Stats.Rejected.Load(), "failed": s.pipe.Stats.Failed.Load()}
	if !oldest.IsZero() {
		out["oldest"] = oldest
	}
	if saved != "" {
		out["backup"] = saved
	}
	return reply(w, http.StatusOK, out)
}

// WatchDisk raises an alert while there is still time to make room. Once the disk is full,
// neither logs nor alerts can be stored.
func (s *Server) WatchDisk(ctx context.Context, every time.Duration, space func(string) (free, total uint64, err error)) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for reported := false; ; {
		free, total, err := space(s.store.Dir())
		low := err == nil && disk.Low(free, total)
		if low && !reported {
			now := time.Now().UTC()
			if _, err := s.pipe.Submit([]*event.Event{{ID: event.NewID(), Time: now, Received: now, Host: "yamori", Message: "the disk of the Yamori server is almost full",
				Source: event.LogSource{Product: "yamori", Service: "disk"}, Fields: map[string]any{"outcome": "low", "free_mb": int64(free >> 20)}}}); err != nil {
				slog.Warn("disk event dropped", "err", err)
				low = false // tried again at the next tick
			}
		}
		reported = low
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
