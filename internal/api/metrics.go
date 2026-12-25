package api

import (
	"fmt"
	"net/http"
	"time"
)

// Metrics serves counters in the Prometheus text format. It has no sign-in, so it is only
// attached to its own listener.
func (s *Server) Metrics() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		p := &s.pipe.Stats
		var lost int64
		if s.syslog != nil {
			lost = s.syslog.Lost()
		}
		used, _, _ := s.store.Usage(r.Context())
		d := s.pipe.Detector()
		for _, m := range []struct {
			name, kind, help string
			value            int64
		}{
			{"yamori_events_accepted_total", "counter", "Events taken into the queue.", p.Accepted.Load()},
			{"yamori_events_rejected_total", "counter", "Events refused because the queue was full.", p.Rejected.Load()},
			{"yamori_events_stored_total", "counter", "Events written to the database.", p.Stored.Load()},
			{"yamori_events_failed_total", "counter", "Events that could not be written.", p.Failed.Load()},
			{"yamori_alerts_total", "counter", "Alerts raised or updated.", p.Alerts.Load()},
			{"yamori_correlation_evicted_total", "counter", "Correlation groups dropped because memory limits were reached.", d.Evicted()},
			{"yamori_syslog_lost_total", "counter", "Received syslog messages that had to be dropped.", lost},
			{"yamori_queue_events", "gauge", "Events waiting in the queue.", int64(s.pipe.Depth())},
			{"yamori_database_bytes", "gauge", "Size of the stored events and alerts.", used},
			{"yamori_rules", "gauge", "Rules and correlations loaded.", int64(len(d.Engine().Rules) + len(d.Engine().Correlations))},
			{"yamori_uptime_seconds", "gauge", "Seconds since the server started.", int64(time.Since(s.started).Seconds())},
		} {
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s %d\n", m.name, m.help, m.name, m.kind, m.name, m.value)
		}
	})
}
