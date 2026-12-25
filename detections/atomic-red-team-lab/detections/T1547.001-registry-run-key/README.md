# Registry Run Key Persistence

Also detected in EDR: [../../../../edr/02-detections/T1547.001-registry-run-key/](../../../../edr/02-detections/T1547.001-registry-run-key/)

**MITRE ATT&CK: [T1547.001 - Boot or Logon Autostart Execution: Registry Run Keys](https://attack.mitre.org/techniques/T1547/001/)**

## What was run
Atomic Red Team test `T1547.001-1`, which used `reg.exe` to write a value under
`...\CurrentVersion\Run` pointing to an executable.

## Telemetry
Sysmon **Event ID 13** (registry value set), confirming Sysmon registry monitoring is
enabled on this host. The event captured `reg.exe` writing a `Run\Atomic Red Team`
value with the executable path in `Details`.

![Splunk detection match](screenshots/search.png)

## Detection (SPL)
```
index=wineventlog EventCode=13 (TargetObject="*\\CurrentVersion\\Run\\*" OR TargetObject="*\\CurrentVersion\\RunOnce\\*")
| table _time, host, Image, TargetObject, Details
```
Covers both `Run` and `RunOnce`, HKLM and HKU.

## Result
Deployed as a scheduled, app-shared alert. **Confirmed firing.**

![Alert triggered](screenshots/alert.png)

## Tuning
Legitimate software registers autostart entries; allow-list known installers and
signed binaries before production.

Sigma rule: [rule.yml](rule.yml)
