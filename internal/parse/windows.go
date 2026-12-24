package parse

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"nazar/internal/event"
)

// channels maps event log names to the service names that Sigma rules use.
var channels = map[string]string{
	"security": "security", "system": "system", "application": "application",
	"microsoft-windows-sysmon/operational":     "sysmon",
	"microsoft-windows-powershell/operational": "powershell", "powershellcore/operational": "powershell", "windows powershell": "powershell-classic",
	"microsoft-windows-windows defender/operational":                     "windefend",
	"microsoft-windows-taskscheduler/operational":                        "taskscheduler",
	"microsoft-windows-wmi-activity/operational":                         "wmi",
	"microsoft-windows-bits-client/operational":                          "bits-client",
	"microsoft-windows-codeintegrity/operational":                        "codeintegrity-operational",
	"microsoft-windows-appxdeploymentserver/operational":                 "appxdeployment-server",
	"microsoft-windows-appxpackaging/operational":                        "appxpackaging-om",
	"microsoft-windows-windows firewall with advanced security/firewall": "firewall-as",
	"microsoft-windows-dns client events/operational":                    "dns-client",
	"dns server": "dns-server", "microsoft-windows-dns-server/analytical": "dns-server-analytic", "microsoft-windows-dns-server/audit": "dns-server-audit",
	"microsoft-windows-ntlm/operational":                 "ntlm",
	"microsoft-windows-iis-configuration/operational":    "iis-configuration",
	"microsoft-windows-security-mitigations/kernel mode": "security-mitigations", "microsoft-windows-security-mitigations/user mode": "security-mitigations",
	"microsoft-windows-applocker/exe and dll": "applocker", "microsoft-windows-applocker/msi and script": "applocker",
	"microsoft-windows-applocker/packaged app-deployment": "applocker", "microsoft-windows-applocker/packaged app-execution": "applocker",
	"microsoft-windows-terminalservices-localsessionmanager/operational": "terminalservices-localsessionmanager",
	"microsoft-windows-smbserver/connectivity":                           "smbserver-connectivity",
	"microsoft-windows-smbclient/security":                               "smbclient-security", "microsoft-windows-smbclient/connectivity": "smbclient-connectivity",
	"microsoft-windows-shell-core/operational":   "shell-core",
	"microsoft-windows-printservice/operational": "printservice-operational", "microsoft-windows-printservice/admin": "printservice-admin",
	"openssh/operational":                                                      "openssh",
	"microsoft-servicebus-client":                                              "microsoft-servicebus-client",
	"microsoft-windows-lsa/operational":                                        "lsa-server",
	"microsoft-windows-ldap-client/debug":                                      "ldap",
	"microsoft-windows-diagnosis-scripted/operational":                         "diagnosis-scripted",
	"microsoft-windows-certificateservicesclient-lifecycle-system/operational": "certificateservicesclient-lifecycle-system",
	"microsoft-windows-capi2/operational":                                      "capi2",
	"ad fs/admin":                                                              "adfs",
	"microsoft-windows-dhcp-server/operational":                                "dhcp",
	"microsoft-servicebus-client/operational":                                  "microsoft-servicebus-client",
	"microsoft-servicebus-client/admin":                                        "microsoft-servicebus-client",
	"microsoft-windows-bitlocker/bitlocker management":                         "bitlocker",
	"microsoft-windows-vhdmp/operational":                                      "vhdmp",
	"microsoft-windows-appmodel-runtime/admin":                                 "appmodel-runtime",
	"microsoft-windows-application-experience/program-telemetry":               "application-experience",
	"microsoft-windows-application-experience/program-compatibility-assistant": "application-experience",
	"microsoft-windows-hyper-v-worker":                                         "hyper-v-worker",
	"microsoft-iis-configuration/operational":                                  "iis-configuration",
	"microsoft-windows-kernel-eventtracing":                                    "kernel-event-tracing",
	"microsoft-windows-kernel-shimengine/operational":                          "kernel-shimengine",
	"microsoft-windows-kernel-shimengine/diagnostic":                           "kernel-shimengine",
	"microsoft-windows-ntfs/operational":                                       "ntfs",
	"microsoft-windows-sense/operational":                                      "sense",
	"msexchange management":                                                    "msexchange-management",
	"microsoft-windows-driverframeworks-usermode/operational":                  "driver-framework",
}

// sysmon maps event numbers to Sigma categories.
var sysmon = map[int64]string{1: "process_creation", 2: "file_change", 3: "network_connection", 4: "sysmon_status", 5: "process_termination",
	6: "driver_load", 7: "image_load", 8: "create_remote_thread", 9: "raw_access_thread", 10: "process_access", 11: "file_event",
	12: "registry_add", 13: "registry_set", 14: "registry_rename", 15: "create_stream_hash", 16: "sysmon_status", 17: "pipe_created", 18: "pipe_created",
	19: "wmi_event", 20: "wmi_event", 21: "wmi_event", 22: "dns_query", 23: "file_delete", 24: "clipboard_capture", 25: "process_tampering",
	26: "file_delete_detected", 27: "file_block_executable", 28: "file_block_shredding", 29: "file_executable_detected", 255: "sysmon_error"}

// Windows parses event log entries as JSON, in the layout of Winlogbeat, of evtx_dump, or
// with all fields on one level as NXLog writes them.
func Windows(line string, _ time.Time) (*event.Event, error) {
	dec := json.NewDecoder(bytes.NewReader([]byte(line)))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	system, data, stamp := map[string]any{}, map[string]any{}, ""
	if w, ok := m["winlog"].(map[string]any); ok { // Winlogbeat
		system["Channel"], system["EventID"], system["Computer"], system["Provider_Name"] = w["channel"], w["event_id"], w["computer_name"], w["provider_name"]
		for _, part := range []string{"event_data", "user_data"} {
			if d, ok := w[part].(map[string]any); ok {
				data = d
			}
		}
		stamp, _ = m["@timestamp"].(string)
	} else if e, ok := m["Event"].(map[string]any); ok { // evtx_dump
		s, _ := e["System"].(map[string]any)
		for k, v := range s {
			if sub, ok := v.(map[string]any); ok {
				attrs, _ := sub["#attributes"].(map[string]any)
				for a, x := range attrs {
					system[k+"_"+a] = x
				}
				if v, ok = sub["#text"]; !ok {
					continue
				}
			}
			system[k] = v
		}
		if d, ok := e["EventData"].(map[string]any); ok {
			data = d
		} else if d, ok := e["UserData"].(map[string]any); ok {
			for _, inner := range d {
				if x, ok := inner.(map[string]any); ok {
					data = x
				}
			}
		}
	} else {
		data = m
		for _, k := range []string{"Channel", "EventID", "Computer", "Provider_Name"} {
			system[k] = m[k]
		}
		if system["Computer"] == nil {
			system["Computer"] = m["Hostname"]
		}
		if system["Provider_Name"] == nil {
			system["Provider_Name"] = m["SourceName"]
		}
		stamp = first(m, "@timestamp", "TimeCreated", "EventTime", "UtcTime")
	}
	if s, ok := system["TimeCreated_SystemTime"].(string); ok {
		stamp = s
	}
	when, _ := parseTime(stamp)
	return WindowsRecord(when, system, data)
}

// WindowsRecord turns one event log record into an event with the field names Sigma uses.
func WindowsRecord(when time.Time, system, data map[string]any) (*event.Event, error) {
	f, err := event.Flatten(data)
	if err != nil {
		return nil, err
	}
	sys, err := event.Flatten(system)
	if err != nil {
		return nil, err
	}
	id, ok := integer(sys["EventID"])
	if !ok {
		return nil, ErrFormat
	}
	for _, k := range []string{"Channel", "Provider_Name", "Computer", "Level", "Task", "Keywords"} {
		if v := sys[k]; v != nil && v != "" {
			f[k] = v
		}
	}
	f["EventID"] = id
	channel := strings.ToLower(Str(sys["Channel"]))
	ev := &event.Event{Time: when, Host: Str(sys["Computer"]), Fields: f, Source: event.LogSource{Product: "windows", Service: channels[channel]}}
	if ev.Source.Service == "" {
		ev.Source.Service = channel
	}
	ev.Source.Category = category(ev.Source.Service, id, f)
	entities(ev, id)
	ev.Message = summary(ev, id)
	return ev, nil
}

func category(service string, id int64, f map[string]any) string {
	switch {
	case service == "sysmon":
		if id == 12 && strings.HasPrefix(Str(f["EventType"]), "Delete") {
			return "registry_delete"
		}
		return sysmon[id]
	case service == "security" && id == 4688:
		for to, from := range map[string]string{"Image": "NewProcessName", "ParentImage": "ParentProcessName", "CommandLine": "ProcessCommandLine", "User": "SubjectUserName", "IntegrityLevel": "MandatoryLabel", "ProcessId": "NewProcessId", "LogonId": "SubjectLogonId"} {
			if _, taken := f[to]; !taken && f[from] != nil {
				f[to] = f[from]
			}
		}
		return "process_creation"
	case service == "powershell" && id == 4104:
		return "ps_script"
	case service == "powershell" && id == 4103:
		return "ps_module"
	case service == "powershell-classic" && id == 400:
		return "ps_classic_start"
	case service == "powershell-classic" && id == 600:
		return "ps_classic_provider_start"
	}
	return ""
}

// entities adds the account and address under the names that link alerts across sources.
func entities(ev *event.Event, id int64) {
	f := ev.Fields
	user := first(f, "User", "TargetUserName", "SubjectUserName")
	if ev.Source.Service == "security" && !slices.Contains([]int64{4624, 4625, 4648, 4768, 4769, 4771, 4776}, id) {
		user = first(f, "SubjectUserName", "TargetUserName") // who did it, not whom it was done to
	}
	user = user[strings.LastIndexByte(user, '\\')+1:]
	if _, taken := f["user"]; !taken && user != "" && user != "-" {
		f["user"] = user
	}
	for _, k := range []string{"IpAddress", "SourceIp", "ClientAddress"} {
		if a, err := netip.ParseAddr(Str(f[k])); err == nil && !a.Unmap().IsLoopback() && !a.IsUnspecified() {
			if _, taken := f["src_ip"]; !taken {
				f["src_ip"] = a.Unmap().String()
			}
		}
	}
}

// summary is the text shown in lists, since the files do not hold the full message.
func summary(ev *event.Event, id int64) string {
	f := ev.Fields
	if c := first(f, "CommandLine", "ScriptBlockText"); c != "" {
		return c
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %d", ev.Source.Service, id)
	keys := make([]string, 0, len(f))
	for k := range f {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if slices.Contains([]string{"Channel", "Provider_Name", "Computer", "Level", "Task", "Keywords", "EventID", "user", "src_ip"}, k) || f[k] == nil {
			continue
		}
		if fmt.Fprintf(&b, " %s=%s", k, Str(f[k])); b.Len() > 1000 {
			break
		}
	}
	return strings.ToValidUTF8(b.String()[:min(b.Len(), 1200)], "")
}

// Str renders a field value, and nothing for a missing one.
func Str(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func integer(v any) (int64, bool) {
	switch t := v.(type) {
	case int64:
		return t, true
	case string:
		n, err := strconv.ParseInt(t, 10, 64)
		return n, err == nil
	}
	return 0, false
}
