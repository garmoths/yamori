// Package enrich adds what Yamori knows to an event before rules see it: which account is
// behind an audit record, and whether an address, domain or file hash is known to be bad.
package enrich

import (
	"sync/atomic"

	"yamori/internal/event"
)

// Fields set by this package. A sender cannot set them itself.
const (
	Indicator = "threat_indicator"
	List      = "threat_list"
)

// Enricher is used by the single consumer of the pipeline. Only Use may be called from elsewhere.
type Enricher struct {
	lists  atomic.Pointer[Lists]
	audit  audit
	logins *Logins
}

// New returns an Enricher without threat lists.
func New() *Enricher { return &Enricher{audit: audit{calls: map[string]map[string]any{}}} }

// Remember reports logins from networks that are new to an account. Call it before the first event.
func (e *Enricher) Remember(l *Logins) { e.logins = l }

// Use replaces the threat lists.
func (e *Enricher) Use(l *Lists) { e.lists.Store(l) }

// Apply changes ev in place.
func (e *Enricher) Apply(ev *event.Event) {
	delete(ev.Fields, Indicator)
	delete(ev.Fields, List)
	delete(ev.Fields, NewNetwork)
	e.audit.join(ev)
	e.logins.apply(ev)
	if indicator, list, ok := e.lists.Load().Match(ev); ok {
		ev.Fields[Indicator], ev.Fields[List] = indicator, list
	}
}

// audit remembers recent system calls. The kernel describes one action in several records with
// a shared number: SYSCALL says who and which program, EXECVE only which command.
type audit struct {
	calls map[string]map[string]any
	order [auditCalls]string // ring of keys, oldest first from next
	next  int
}

const auditCalls = 8192

var fromSyscall = []string{"user", "auid", "uid", "pid", "ppid", "exe", "comm", "tty", "key"}

func (a *audit) join(ev *event.Event) {
	if ev.Source.Service != "auditd" {
		return
	}
	id, _ := ev.Fields["audit_id"].(string)
	if id == "" {
		return
	}
	// The time belongs to the number, which starts again after a reboot.
	key := ev.Host + "\x00" + id + "\x00" + ev.Time.UTC().Format("20060102150405.000")
	if ev.Fields["type"] == "SYSCALL" {
		keep := map[string]any{}
		for _, k := range fromSyscall {
			if v, ok := ev.Fields[k]; ok {
				keep[k] = v
			}
		}
		if _, known := a.calls[key]; !known {
			delete(a.calls, a.order[a.next])
			a.order[a.next] = key
			a.next = (a.next + 1) % auditCalls
		}
		a.calls[key] = keep
		return
	}
	for k, v := range a.calls[key] {
		if _, ok := ev.Fields[k]; !ok && len(ev.Fields) < event.MaxFields {
			ev.Fields[k] = v
		}
	}
}
