package live

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"yamori/internal/detect"
	"yamori/internal/sigma"
	"yamori/rules"
)

func TestMonitor(t *testing.T) {
	e, err := sigma.LoadFS(rules.Files)
	if err != nil {
		t.Fatal(err)
	}
	m, calls := New(e), 0
	m.Host, m.Since, m.OnAlert = "here", time.Now().Add(-time.Hour), func(detect.Alert) { calls++ }
	line := func(ago time.Duration, what string) string {
		return fmt.Sprintf("%s web1 sshd[1]: %s password for root from 203.0.113.7 port 1 ssh2\n", time.Now().Add(-ago).Format(time.RFC3339), what)
	}
	var b strings.Builder
	for i := range 12 {
		b.WriteString(line(48*time.Hour, "Failed")) // before Since
		b.WriteString(line(10*time.Minute-time.Duration(i)*time.Second, "Failed"))
	}
	m.Add("syslog", []byte(b.String()+line(5*time.Minute, "Accepted")+"nonsense\n\n"))
	if all, unread := m.Lines(); all != 14 || unread != 1 {
		t.Errorf("%d lines, %d unread", all, unread)
	}
	ctx := context.Background()
	as, _, _ := m.Alerts(ctx)
	id := ""
	for _, a := range as {
		if a.Level == "critical" {
			id = a.ID
		}
	}
	if id == "" || calls == 0 {
		t.Fatalf("the break-in was not found: %+v", as)
	}
	d, err := m.Detail(ctx, id)
	if err != nil || len(d.Events) == 0 || d.Description == "" {
		t.Errorf("%+v %v", d, err)
	}
	if err := m.SetStatus(ctx, id, "resolved"); err != nil {
		t.Fatal(err)
	}
	if left, _, _ := m.Alerts(ctx); len(left) != len(as)-1 {
		t.Error("a resolved alert is still listed")
	}
	select {
	case <-m.Changed():
	default:
		t.Error("no change was reported")
	}
}
