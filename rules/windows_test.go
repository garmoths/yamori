package rules_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"time"

	"yamori/internal/detect"
	"yamori/internal/parse"
	"yamori/internal/sigma"
	"yamori/rules"
)

// Each Windows rule must recognise its example. The simulate package makes sure that no rule
// lacks both an example and a step in the simulated intrusion.
func TestWindowsRulesFire(t *testing.T) {
	t.Parallel()
	e, err := sigma.LoadFS(rules.Files)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("testdata/windows.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var c struct {
			Rule   string
			Events []json.RawMessage
		}
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
		d, fired := detect.New(e), false
		for i, line := range c.Events {
			ev, err := parse.Line("windows", string(line), now)
			if err != nil {
				t.Fatalf("%s: %v", c.Rule, err)
			}
			ev.Time = now.Add(time.Duration(i) * time.Second)
			for _, a := range d.Process(ev) {
				fired = fired || a.RuleID == c.Rule
			}
		}
		if !fired {
			t.Errorf("rule %s did not fire on its example", c.Rule)
		}
	}
}

// Windows does all of the "quiet" things by itself. The exception for each must stay narrow,
// so that a close variant still raises the alert.
func TestWindowsRulesSpareNormalWork(t *testing.T) {
	t.Parallel()
	e, err := sigma.LoadFS(rules.Files)
	if err != nil {
		t.Fatal(err)
	}
	type fields = map[string]any
	const (
		sysmon = "Microsoft-Windows-Sysmon/Operational"
		ps     = "Microsoft-Windows-PowerShell/Operational"
		win    = `C:\Windows\System32\`
	)
	for _, c := range []struct {
		name         string
		channel      string
		id           int64
		quiet, alert fields
	}{
		{"win_shell_odd_parent", sysmon, 1,
			fields{"ParentImage": win + "spoolsv.exe", "Image": win + "regsvr32.exe", "CommandLine": win + `regsvr32.exe /s "C:\Windows\system32\spool\drivers\x64\3\PrintConfig.dll"`},
			fields{"ParentImage": win + "spoolsv.exe", "Image": win + "regsvr32.exe", "CommandLine": `regsvr32.exe /s "C:\Users\Public\x.dll"`}},
		{"win_shell_odd_parent", "Security", 4688,
			fields{"ParentProcessName": win + "spoolsv.exe", "NewProcessName": win + "regsvr32.exe", "CommandLine": ""},
			fields{"ParentProcessName": win + "spoolsv.exe", "NewProcessName": win + "cmd.exe", "CommandLine": ""}},
		{"win_shell_from_service_host", sysmon, 1,
			fields{"ParentImage": win + "svchost.exe", "ParentCommandLine": win + "svchost.exe -k iissvcs", "Image": win + "cmd.exe", "CommandLine": `cmd /C ".\inetsrv\iissetup.exe /keygen "`},
			fields{"ParentImage": win + "svchost.exe", "ParentCommandLine": win + "svchost.exe -k iissvcs", "Image": win + "cmd.exe", "CommandLine": "cmd /c whoami"}},
		{"win_unbacked_access", sysmon, 10,
			fields{"SourceImage": `C:\Users\a\Downloads\app.Installer.exe`, "TargetImage": `C:\Windows\explorer.exe`, "GrantedAccess": "0x1fffff", "CallTrace": "UNKNOWN(1)"},
			fields{"SourceImage": `C:\Users\a\Downloads\app.Installer.exe`, "TargetImage": win + "lsass.exe", "GrantedAccess": "0x1410", "CallTrace": "UNKNOWN(1)"}},
		{"win_dll_writable", sysmon, 7,
			fields{"Image": win + "msiexec.exe", "ImageLoaded": `C:\Users\a\AppData\Local\Temp\MSIAB6C.tmp`},
			fields{"Image": win + "msiexec.exe", "ImageLoaded": `C:\Users\a\AppData\Local\Temp\evil.dll`}},
		{"win_admin_account_registry", sysmon, 13,
			fields{"TargetObject": `HKLM\SAM\SAM\Domains\Account\Users\000001F4\F`},
			fields{"TargetObject": `HKLM\SAM\SAM\Domains\Account\Users\000001F4\V`}},
		{"win_registry_link", sysmon, 13,
			fields{"Image": win + "spoolsv.exe", "TargetObject": `HKLM\System\CurrentControlSet\Control\Print\Printers\SymbolicLinkValue`},
			fields{"Image": win + "spoolsv.exe", "TargetObject": `HKLM\SOFTWARE\Policies\SymbolicLinkValue`}},
		{"win_registry_link", sysmon, 13,
			fields{"Image": win + "csrss.exe", "TargetObject": `HKLM\System\CurrentControlSet\Control\Video\{A}\0000\SymbolicLinkValue`},
			fields{"Image": `C:\x.exe`, "TargetObject": `HKLM\System\CurrentControlSet\Control\Video\{A}\0000\SymbolicLinkValue`}},
		{"win_security_service_start", sysmon, 13,
			fields{"Image": win + "services.exe", "TargetObject": `HKLM\System\CurrentControlSet\Services\WdNisDrv\Start`, "Details": "DWORD (0x00000003)"},
			fields{"Image": win + "services.exe", "TargetObject": `HKLM\System\CurrentControlSet\Services\WinDefend\Start`, "Details": "DWORD (0x00000003)"}},
		{"win_debug_privilege", "Security", 4703,
			fields{"EnabledPrivilegeList": "SeLoadDriverPrivilege", "ProcessName": `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe`},
			fields{"EnabledPrivilegeList": "SeLoadDriverPrivilege", "ProcessName": `C:\ProgramData\MsMpEng.exe`}},
		{"win_weak_account_flag", "Security", 4738,
			fields{"UserAccountControl": "%%2048"}, fields{"UserAccountControl": "%%2082"}},
		{"win_service_shell", "Security", 4697,
			fields{"ServiceFileName": `C:\ProgramData\Microsoft\Windows Defender\Definition Updates\{9}\MpKslDrv.sys`},
			fields{"ServiceFileName": `C:\ProgramData\MpKslDrv.sys`}},
		{"win_remote_powershell", "Microsoft-Windows-WinRM/Operational", 91,
			fields{"resourceUri": "http://schemas.microsoft.com/powershell/Microsoft.Windows.ServerManagerWorkflows"},
			fields{"resourceUri": "http://schemas.microsoft.com/powershell/Microsoft.PowerShell"}},
		{"win_ps_flagged", ps, 4104,
			fields{"ScriptBlockText": "x", "Path": `C:\Windows\TEMP\SDIAG_79e4f912-17a8-4993-a0fa-1e665a86dd7e\CL_Utility.ps1`},
			fields{"ScriptBlockText": "x", "Path": `C:\Windows\TEMP\CL_Utility.ps1`}},
		{"win_account_renamed", "Security", 4781,
			fields{"OldTargetUserName": "Administrators", "NewTargetUserName": "Administrators"},
			fields{"OldTargetUserName": "ali", "NewTargetUserName": "Administrators"}},
		{"win_random_service", "System", 7045,
			fields{"ServiceName": "VBoxWddm", "ServiceType": "kernel mode driver"},
			fields{"ServiceName": "gdKhvCScykzNFZKd", "ServiceType": "user mode service"}},
		{"win_vault_read", "Security", 5382,
			fields{"Schema": "{1D4350A3-330D-4AF9-B3FF-A927A45998AC}"},
			fields{"Schema": "{3CCD5499-87A8-4B10-A215-608888DD3B55}"}},
		{"win_script_from_web", sysmon, 1,
			fields{"Image": win + "rundll32.exe", "CommandLine": `rundll32.exe C:\Windows\system32\shell32.dll,OpenAs_RunDLL C:\Users\a\Downloads\b.msu`},
			fields{"Image": win + "rundll32.exe", "CommandLine": `rundll32.exe C:\Users\a\Downloads\b.dll,Run`}},
	} {
		for want, data := range map[bool]fields{false: c.quiet, true: c.alert} {
			ev, err := parse.WindowsRecord(time.Now(), fields{"Channel": c.channel, "EventID": c.id, "Level": "3"}, data)
			if err != nil {
				t.Fatal(err)
			}
			got := false
			for _, r := range e.Match(ev) {
				got = got || r.Name == c.name
			}
			if got != want {
				t.Errorf("%s fired: %v, want %v for %v", c.name, got, want, data)
			}
		}
	}
}
