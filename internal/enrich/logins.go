package enrich

import (
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"yamori/internal/event"
)

// NewNetwork is set on a successful login from a network the account has never used.
const NewNetwork = "new_network"

const (
	learning   = 7 * 24 * time.Hour // how long an account must be known before anything is new
	maxLogins  = 50_000
	touchAfter = 24 * time.Hour
)

// Login is a network that an account has used.
type Login struct {
	Account, Network string
	First, Last      time.Time
}

// Logins remembers from where each account logs in.
type Logins struct {
	seen  map[string]map[string]*Login
	count int
	save  func(Login) error
}

// NewLogins starts with what is known already. save is called for every change worth keeping.
func NewLogins(known []Login, save func(Login) error) *Logins {
	l := &Logins{seen: map[string]map[string]*Login{}, save: save}
	for _, k := range known {
		l.put(k)
	}
	return l
}

func (l *Logins) put(k Login) {
	if l.seen[k.Account] == nil {
		l.seen[k.Account] = map[string]*Login{}
	}
	l.seen[k.Account][k.Network] = &k
	l.count++
}

// network is wide, because home connections and phones get other addresses all the time, but
// mostly from the same range.
func network(text string) (string, bool) {
	ip, err := netip.ParseAddr(text)
	if err != nil || ip.IsLoopback() || ip.IsUnspecified() {
		return "", false
	}
	ip = ip.Unmap().WithZone("")
	bits := 32
	if ip.Is4() {
		bits = 16
	}
	p, err := ip.Prefix(bits)
	return p.String(), err == nil
}

func (l *Logins) apply(ev *event.Event) {
	if l == nil || ev.Fields["action"] != "login" || ev.Fields["outcome"] != "success" {
		return
	}
	user, _ := ev.Fields["user"].(string)
	src, _ := ev.Fields["src_ip"].(string)
	from, ok := network(src)
	if user == "" || !ok {
		return
	}
	account := strings.ToLower(user + "@" + ev.Host)
	if known := l.seen[account][from]; known != nil {
		if ev.Time.Sub(known.Last) > touchAfter {
			known.Last = ev.Time
			l.keep(*known)
		}
		return
	}
	oldest := ev.Time
	for _, k := range l.seen[account] {
		if k.First.Before(oldest) {
			oldest = k.First
		}
	}
	if ev.Time.Sub(oldest) >= learning {
		ev.Fields[NewNetwork] = from
	}
	if l.count < maxLogins {
		k := Login{account, from, ev.Time, ev.Time}
		l.put(k)
		l.keep(k)
	}
}

func (l *Logins) keep(k Login) {
	if err := l.save(k); err != nil {
		slog.Error("login not remembered", "err", err)
	}
}
