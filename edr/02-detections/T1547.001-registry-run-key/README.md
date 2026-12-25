# T1547.001 — Registry Run Key Persistence (LimaCharlie D&R)

| | |
|---|---|
| **MITRE ATT&CK** | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) — Boot or Logon Autostart Execution: Registry Run Keys |
| **Platform** | Windows (LimaCharlie EDR) |
| **Event source** | `NEW_PROCESS` |
| **Rule** | [`rule.yml`](rule.yml) (`general.registry-run-key`) |
| **Also detected in** | Splunk (Sysmon event 13) — see [`../../../detections/atomic-red-team-lab/detections/T1547.001-registry-run-key/`](../../../detections/atomic-red-team-lab/detections/T1547.001-registry-run-key/) |

## Why detect this

The `...\CurrentVersion\Run` and `RunOnce` registry keys run their contents
automatically at user logon, which makes them one of the most-used persistence
spots for malware. Writing a payload path there is a reliable way to survive a
reboot.

## Detection logic

Fires on `NEW_PROCESS` where **all** hold:

1. **`FILE_PATH` ends with `reg.exe`** (case-insensitive).
2. **`COMMAND_LINE` contains `add`**.
3. **`COMMAND_LINE` matches** `(?i)currentversion\\run(once)?`, the Run or
   RunOnce autostart path.

## Response

Live action is `report`, with optional `history_dump` enrichment (commented in
`rule.yml`). Mitigation note: the real fix is removing the value
(`reg delete ... /v <name> /f`); auto-deleting on every hit is risky, so reserve
it for a high-confidence response.

## Test and result

```powershell
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v lcdrtest /t REG_SZ /d "cmd.exe /c echo test" /f
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v lcdrtest /f
```

Result:

- **Detection:** `T1547.001 - Registry Run Key Persistence`
- **Time:** 2026-12-25 21:49:16 UTC
- **Host:** `ec2amaz-id7tqrr.lab.local`
- **Command line:** `reg.exe add HKCU\Software\Microsoft\Windows\CurrentVersion\...`

Evidence: `screenshots/detection-fired.png`.

## Tuning notes

- **False positives:** legitimate installers add Run keys. Allow-list known-good
  value names or payload paths rather than loosening the match.
- **Evasion to watch:** this rule keys on `reg.exe`. PowerShell
  (`Set-ItemProperty`) and direct registry API writes bypass it. The
  **`AUTORUN_CHANGE`** event is the tool-agnostic upgrade: it fires on the
  persistence change itself, whatever wrote it, and is the EDR twin of the Sysmon
  registry detection already built in Splunk.
