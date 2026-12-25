package ship

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"yamori/internal/build"
)

// Heartbeat tells the server that the agent is running, also when no log line is written.
// The server raises an alert when the signal stops, since stopping the agent hides an attack.
func Heartbeat(ctx context.Context, c *http.Client, url, token string, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for failing := false; ; {
		req, err := http.NewRequestWithContext(ctx, "POST", url, nil)
		if err != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Yamori-Version", build.Number)
		res, err := c.Do(req)
		if err == nil {
			res.Body.Close()
		}
		bad := err != nil || res.StatusCode != http.StatusNoContent
		if bad && !failing && ctx.Err() == nil {
			slog.Warn("heartbeat not accepted", "err", err)
		}
		failing = bad
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
