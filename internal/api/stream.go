package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"nazar/internal/detect"
	"nazar/internal/store"
)

const (
	maxStreams = 200
	heartbeat  = 20 * time.Second
)

// hub fans alerts out to browsers. A client that cannot keep up is disconnected and will
// reconnect, so it never slows down detection.
type hub struct {
	mu      sync.Mutex
	clients map[chan []byte]bool
	closed  bool
}

func newHub() *hub { return &hub{clients: map[chan []byte]bool{}} }

func (h *hub) join() (chan []byte, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || len(h.clients) >= maxStreams {
		return nil, false
	}
	c := make(chan []byte, 64)
	h.clients[c] = true
	return c, true
}

func (h *hub) leave(c chan []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.clients[c] {
		delete(h.clients, c)
		close(c)
	}
}

func (h *hub) publish(alerts []detect.Alert) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.clients) == 0 {
		return
	}
	for _, a := range alerts {
		b, err := json.Marshal(a)
		if err != nil {
			continue
		}
		for c := range h.clients {
			select {
			case c <- b:
			default:
				delete(h.clients, c)
				close(c)
			}
		}
	}
}

func (h *hub) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	for c := range h.clients {
		delete(h.clients, c)
		close(c)
	}
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request, _ store.User) error {
	c, ok := s.hub.join()
	if !ok {
		return fail(http.StatusServiceUnavailable, "too many live connections")
	}
	defer s.hub.leave(c)
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	send := func(msg string) bool {
		rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		_, err := fmt.Fprint(w, msg)
		return err == nil && rc.Flush() == nil
	}
	if !send("retry: 3000\n\n") {
		return nil
	}
	tick := time.NewTicker(heartbeat)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return nil
		case b, ok := <-c:
			if !ok || !send("event: alert\ndata: "+string(b)+"\n\n") {
				return nil
			}
		case <-tick.C:
			// A long-lived stream must not outlive the session that opened it.
			if _, err := s.session(r); err != nil || !send(": ping\n\n") {
				return nil
			}
		}
	}
}
