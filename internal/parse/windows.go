package parse

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"yamori/internal/event"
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
	"dns server": "dns-server", "microsoft-windows-dns-server/analytical": "dns-server-analytic", "microsoft-windows-dnsserver/audit": "dns-server-audit", "microsoft-windows-dns-server/audit": "dns-server-audit",
	"microsoft-windows-ntlm/operational":                 "ntlm",
	"microsoft-windows-iis-configuration/operational":    "iis-configuration",
	"microsoft-windows-security-mitigations/kernel mode": "security-mitigations", "microsoft-windows-security-mitigations/user mode": "security-mitigations",
	"microsoft-windows-applocker/exe and dll": "applocker", "microsoft-windows-applocker/msi and script": "applocker",
	"microsoft-windows-applocker/packaged app-deployment": "applocker", "microsoft-windows-applocker/packaged app-execution": "applocker",
	"microsoft-windows-terminalservices-localsessionmanager/operational":     "terminalservices-localsessionmanager",
	"microsoft-windows-terminalservices-remoteconnectionmanager/operational": "terminalservices-remoteconnectionmanager", "microsoft-windows-winrm/operational": "winrm",
	"microsoft-windows-smbserver/connectivity": "smbserver-connectivity",
	"microsoft-windows-smbclient/security":     "smbclient-security", "microsoft-windows-smbclient/connectivity": "smbclient-connectivity",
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
	when, _ := parseTime(stamp, time.UTC)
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
	if channel == "" { // traces have a provider only
		ev.Source.Service = strings.ToLower(Str(sys["Provider_Name"]))
	}
	ev.Source.Category = category(ev.Source.Service, id, f)
	extract(ev, id)
	entities(ev, id)
	ev.Message = summary(ev, id)
	return ev, nil
}

var integrity = map[string]string{"S-1-16-4096": "Low", "S-1-16-8192": "Medium", "S-1-16-8448": "Medium", "S-1-16-12288": "High", "S-1-16-16384": "System"}

// rename copies values to the field names of Sysmon, given as pairs of new and old name.
func rename(f map[string]any, pairs ...string) {
	for i := 0; i < len(pairs); i += 2 {
		if _, taken := f[pairs[i]]; !taken && f[pairs[i+1]] != nil {
			f[pairs[i]] = f[pairs[i+1]]
		}
	}
}

var volume = regexp.MustCompile(`(?i)^\\device\\harddiskvolume\d+\\`)

// dosPath turns a device path into one with a drive letter. The letter is not in the event;
// C: is right for the system volume, which is the one that rules look at.
func dosPath(s string) string { return volume.ReplaceAllLiteralString(s, `C:\`) }

var controlSet = regexp.MustCompile(`(?i)\\SYSTEM\\ControlSet\d+\\`)

func registryPath(s string) string {
	low := strings.ToLower(s)
	for from, to := range map[string]string{`\registry\machine`: "HKLM", `\registry\user`: "HKU"} {
		if strings.HasPrefix(low, from) {
			s = to + s[len(from):]
		}
	}
	return controlSet.ReplaceAllLiteralString(s, `\System\CurrentControlSet\`)
}

func accessMask(v any) uint64 {
	n, _ := strconv.ParseUint(Str(v), 0, 64)
	return n
}

func lines(v any) string {
	list, ok := v.([]any)
	if !ok {
		return Str(v)
	}
	out := make([]string, len(list))
	for i, x := range list {
		out[i] = Str(x)
	}
	return strings.Join(out, "\n")
}

var (
	sqlClient  = regexp.MustCompile(`(?:\[CLIENT: |<address>)([0-9A-Fa-f.:]+)`)
	clientPort = regexp.MustCompile(`^\[?([0-9A-Fa-f.:]+?)\]?:\d+$`)
)

// extract reads values that some programs write into a text instead of into fields.
func extract(ev *event.Event, id int64) {
	f := ev.Fields
	set := func(k, v string) {
		if _, taken := f[k]; !taken && v != "" {
			f[k] = v
		}
	}
	switch provider := strings.ToUpper(Str(f["Provider_Name"])); {
	case strings.HasPrefix(provider, "MSSQL"):
		text := lines(f["Data"])
		if m := sqlClient.FindStringSubmatch(text); m != nil {
			set("ClientAddress", m[1])
		}
		if list, ok := f["Data"].([]any); ok && id == 18456 && len(list) > 0 {
			set("user", Str(list[0]))
		}
		if id == 33205 { // the audit record is a list of "name:value" lines
			for l := range strings.Lines(text) {
				if k, v, ok := strings.Cut(strings.TrimSpace(l), ":"); ok && sqlFields[k] {
					set(k, v)
				}
			}
			set("user", Str(f["server_principal_name"]))
		}
	case ev.Source.Service == "openssh":
		if process := Str(f["process"]); strings.HasPrefix(process, "sshd") {
			ev.Message = Str(f["payload"])
			enrichSSH(ev)
		}
	case strings.HasPrefix(ev.Source.Service, "microsoft-windows-remotedesktopservices"):
		if m := clientPort.FindStringSubmatch(Str(f["ClientIP"])); m != nil {
			set("ClientAddress", m[1])
		}
	case ev.Source.Service == "terminalservices-remoteconnectionmanager" && id == 1149:
		set("user", Str(f["Param1"]))
		set("ClientAddress", Str(f["Param3"]))
	}
}

var sqlFields = map[string]bool{"action_id": true, "succeeded": true, "server_principal_name": true, "target_server_principal_name": true, "database_name": true, "object_name": true, "statement": true}

func category(service string, id int64, f map[string]any) string {
	switch {
	case service == "sysmon":
		if id == 12 && strings.HasPrefix(Str(f["EventType"]), "Delete") {
			return "registry_delete"
		}
		return sysmon[id]
	case service == "security" && id == 4688:
		if name := integrity[Str(f["MandatoryLabel"])]; name != "" {
			f["IntegrityLevel"] = name
		}
		rename(f, "Image", "NewProcessName", "ParentImage", "ParentProcessName", "CommandLine", "ProcessCommandLine", "User", "SubjectUserName", "IntegrityLevel", "MandatoryLabel", "ProcessId", "NewProcessId", "LogonId", "SubjectLogonId")
		return "process_creation"
	case service == "security" && id == 4657:
		key := registryPath(Str(f["ObjectName"]))
		if name := Str(f["ObjectValueName"]); name != "" {
			key += `\` + name
		}
		f["TargetObject"], f["EventType"] = key, "SetValue"
		rename(f, "Image", "ProcessName", "Details", "NewValue")
		if f["OperationType"] == "%%1906" {
			f["EventType"] = "DeleteValue"
			return "registry_delete"
		}
		return "registry_set"
	case service == "security" && (id == 4656 || id == 4663):
		target, mask := dosPath(Str(f["ObjectName"])), accessMask(f["AccessMask"])
		switch {
		case f["ObjectType"] == "Process":
			f["TargetImage"] = target
			rename(f, "SourceImage", "ProcessName", "GrantedAccess", "AccessMask")
			return "process_access"
		case id == 4663 && f["ObjectType"] == "File" && mask&6 != 0: // write or append
			f["TargetFilename"] = target
			rename(f, "Image", "ProcessName")
			return "file_event"
		}
	case service == "security" && id == 5156:
		f["Image"] = dosPath(Str(f["Application"]))
		f["Initiated"] = strconv.FormatBool(f["Direction"] == "%%14593")
		rename(f, "SourceIp", "SourceAddress", "DestinationIp", "DestAddress", "DestinationPort", "DestPort")
		if f["Direction"] == "%%14592" { // Windows names the local end first, Sysmon the caller
			f["SourceIp"], f["DestinationIp"] = f["DestinationIp"], f["SourceIp"]
			f["DestinationPort"] = f["SourcePort"]
		}
		return "network_connection"
	case service == "powershell-classic" && id == 800: // what a pipeline ran, in plain text
		text := lines(f["Data"])
		f["ScriptBlockText"], f["Payload"], f["ContextInfo"] = text, text, text
		return "ps_pipeline"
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
