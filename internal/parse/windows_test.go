package parse

import (
	"fmt"
	"testing"
	"time"
)

func TestWindows(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct{ line, source, want string }{
		{`{"@timestamp":"2026-12-24T10:00:00.5Z","winlog":{"channel":"Microsoft-Windows-Sysmon/Operational","event_id":"1","computer_name":"PC1","provider_name":"Microsoft-Windows-Sysmon","event_data":{"Image":"C:\\x.exe","CommandLine":"x -y","User":"CORP\\ayse"}}}`,
			"windows/sysmon/process_creation", `1 PC1 ayse <nil> C:\x.exe x -y`},
		{`{"Event":{"System":{"Provider":{"#attributes":{"Name":"Microsoft-Windows-Security-Auditing"}},"EventID":{"#text":4688,"#attributes":{"Qualifiers":0}},"Channel":"Security","Computer":"PC1","TimeCreated":{"#attributes":{"SystemTime":"2026-12-24T10:00:00.5Z"}}},"EventData":{"NewProcessName":"C:\\y.exe","ProcessCommandLine":"y","SubjectUserName":"can","TargetUserName":"-"}}}`,
			"windows/security/process_creation", `4688 PC1 can <nil> C:\y.exe y`},
		{`{"EventTime":"2026-12-24 10:00:00.5","Hostname":"PC1","Channel":"Security","EventID":4625,"TargetUserName":"admin","SubjectUserName":"PC1$","IpAddress":"::ffff:203.0.113.9"}`,
			"windows/security/", `4625 PC1 admin 203.0.113.9 <nil> security 4625 EventTime=2026-12-24 10:00:00.5 Hostname=PC1 IpAddress=::ffff:203.0.113.9 SubjectUserName=PC1$ TargetUserName=admin`},
		{`{"EventTime":"2026-12-24 10:00:00.5","Hostname":"PC1","Channel":"Microsoft-Windows-Sysmon/Operational","EventID":12,"EventType":"DeleteKey","IpAddress":"127.0.0.1"}`,
			"windows/sysmon/registry_delete", `12 PC1 <nil> <nil> <nil> sysmon 12 EventTime=2026-12-24 10:00:00.5 EventType=DeleteKey Hostname=PC1 IpAddress=127.0.0.1`},
	} {
		ev, err := Line("windows", c.line, now)
		if err != nil {
			t.Errorf("%s: %v", c.line, err)
			continue
		}
		f := ev.Fields
		if got := fmt.Sprint(f["EventID"], " ", ev.Host, " ", f["user"], " ", f["src_ip"], " ", f["Image"], " ", ev.Message); got != c.want {
			t.Errorf(" got %s\nwant %s", got, c.want)
		}
		if src := ev.Source.Product + "/" + ev.Source.Service + "/" + ev.Source.Category; src != c.source {
			t.Errorf("%s: %s", c.line, src)
		}
		if !ev.Time.Equal(time.Date(2026, 12, 24, 10, 0, 0, 5e8, time.UTC)) {
			t.Errorf("time %v", ev.Time)
		}
	}
	for _, l := range []string{`{}`, `[]`, `null`, `{"winlog":{"channel":"x"}}`, `{"Event":{"System":3}}`, `x`} {
		if _, err := Line("windows", l, now); err == nil {
			t.Errorf("%s accepted", l)
		}
	}
}
