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

// The same behaviour is written down by different parts of Windows. Rules see one set of names.
func TestWindowsSharedNames(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		channel, provider string
		id                int
		data              map[string]any
		category          string
		want              map[string]any
	}{
		{"Security", "", 4657, map[string]any{"ObjectName": `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa`, "ObjectValueName": "RunAsPPL", "NewValue": "0", "ProcessName": `C:\x.exe`},
			"registry_set", map[string]any{"TargetObject": `HKLM\System\CurrentControlSet\Control\Lsa\RunAsPPL`, "Details": "0", "Image": `C:\x.exe`, "EventType": "SetValue"}},
		{"Security", "", 4657, map[string]any{"ObjectName": `\REGISTRY\USER\S-1-5-21\Run`, "OperationType": "%%1906"},
			"registry_delete", map[string]any{"TargetObject": `HKU\S-1-5-21\Run`, "EventType": "DeleteValue"}},
		{"Security", "", 4663, map[string]any{"ObjectType": "Process", "ObjectName": `\Device\HarddiskVolume4\Windows\System32\lsass.exe`, "ProcessName": `C:\t.exe`, "AccessMask": "0x10"},
			"process_access", map[string]any{"TargetImage": `C:\Windows\System32\lsass.exe`, "SourceImage": `C:\t.exe`, "GrantedAccess": "0x10"}},
		{"Security", "", 4663, map[string]any{"ObjectType": "File", "ObjectName": `C:\a.txt`, "ProcessName": `C:\t.exe`, "AccessMask": "0x2"},
			"file_event", map[string]any{"TargetFilename": `C:\a.txt`, "Image": `C:\t.exe`}},
		{"Security", "", 4663, map[string]any{"ObjectType": "File", "ObjectName": `C:\a.txt`, "AccessMask": "0x1"}, "", map[string]any{"TargetFilename": nil}},
		{"Security", "", 5156, map[string]any{"Application": `\device\harddiskvolume2\windows\explorer.exe`, "Direction": "%%14592", "SourceAddress": "10.0.0.1", "SourcePort": "445", "DestAddress": "10.0.0.2", "DestPort": "50000"},
			"network_connection", map[string]any{"Initiated": "false", "SourceIp": "10.0.0.2", "DestinationIp": "10.0.0.1", "DestinationPort": "445", "Image": `C:\windows\explorer.exe`}},
		{"Security", "", 5156, map[string]any{"Application": "System", "Direction": "%%14593", "SourceAddress": "10.0.0.1", "DestAddress": "10.0.0.2", "DestPort": "389"},
			"network_connection", map[string]any{"Initiated": "true", "SourceIp": "10.0.0.1", "DestinationIp": "10.0.0.2", "DestinationPort": "389", "Image": "System"}},
		{"Windows PowerShell", "PowerShell", 800, map[string]any{"Data": []any{"whoami", "Host=x"}}, "ps_pipeline", map[string]any{"ScriptBlockText": "whoami\nHost=x", "Payload": "whoami\nHost=x"}},
		{"Application", "MSSQL$A", 33205, map[string]any{"Data": []any{"action_id:LGIF\nserver_principal_name:sa\nother:1\nstatement:Login failed [CLIENT: 10.1.1.1]\n"}},
			"", map[string]any{"action_id": "LGIF", "user": "sa", "src_ip": "10.1.1.1", "other": nil}},
		{"OpenSSH/Operational", "OpenSSH", 4, map[string]any{"process": "sshd", "payload": "Failed password for ali from 10.1.1.1 port 5 ssh2"}, "", map[string]any{"user": "ali", "src_ip": "10.1.1.1"}},
		{"Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational", "", 131, map[string]any{"ClientIP": "[fe80::1]:5000"}, "", map[string]any{"src_ip": "fe80::1"}},
		{"Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", "", 1149, map[string]any{"Param1": "ali", "Param3": "10.1.1.1"}, "", map[string]any{"user": "ali", "src_ip": "10.1.1.1"}},
	} {
		ev, err := WindowsRecord(time.Now(), map[string]any{"Channel": c.channel, "Provider_Name": c.provider, "EventID": int64(c.id)}, c.data)
		if err != nil {
			t.Fatal(err)
		}
		if ev.Source.Category != c.category {
			t.Errorf("%d: category %q, want %q", c.id, ev.Source.Category, c.category)
		}
		for k, v := range c.want {
			if ev.Fields[k] != v {
				t.Errorf("%d: %s is %v, want %v", c.id, k, ev.Fields[k], v)
			}
		}
	}
	ev, err := WindowsRecord(time.Now(), map[string]any{"Provider_Name": "Microsoft-Windows-RPC", "EventID": int64(5)}, map[string]any{})
	if err != nil || ev.Source.Service != "microsoft-windows-rpc" {
		t.Errorf("trace without a channel: %+v, %v", ev, err)
	}
}
