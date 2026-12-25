# Suspicious Scheduled Task Creation

Also detected in EDR: [../../../../edr/02-detections/T1053.005-scheduled-task/](../../../../edr/02-detections/T1053.005-scheduled-task/)

**MITRE ATT&CK: [T1053.005 - Scheduled Task/Job: Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)**

## What was run
Atomic Red Team test `T1053.005-1`, which created two persistence tasks via
`schtasks.exe` (parent `cmd.exe`):
- `schtasks /create /tn "T1053_005_OnStartup" /sc onstart /ru system /tr "cmd.exe /c calc.exe"`
- `schtasks /create /tn "T1053_005_OnLogon" /sc onlogon /tr "cmd.exe /c calc.exe"`

## Telemetry
Sysmon **Event ID 1** (process creation) for `schtasks.exe`.

**Finding:** Security **Event ID 4698** ("a scheduled task was created") did **not**
log, because "Audit Other Object Access Events" is disabled. Enabling that policy
would add a higher-fidelity signal; for now the Sysmon process event provides coverage.

![Splunk detection match](screenshots/search.png)

## Detection (SPL)
Flags only the suspicious variants (SYSTEM run-as, logon/startup triggers, or
cmd/powershell actions), not routine installer tasks:
```
index=wineventlog EventCode=1 Image="*\\schtasks.exe" CommandLine="*/create*"
| eval suspicious=if(match(CommandLine,"(?i)/ru\s+system|/sc\s+(onlogon|onstart)|/tr\s+\"?(cmd|powershell)"),"yes","no")
| where suspicious="yes"
| table _time, host, User, ParentImage, CommandLine
```

## Result
Deployed as a scheduled, app-shared alert. **Confirmed firing.**

![Alert triggered](screenshots/alert.png)

## Tuning
Software installers create startup tasks legitimately; allow-list known-good parents
before production.

Sigma rule: [rule.yml](rule.yml)
