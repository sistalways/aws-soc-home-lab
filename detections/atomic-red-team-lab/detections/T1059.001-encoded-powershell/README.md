# Encoded PowerShell Execution

Also detected in EDR: [../../../../edr/02-detections/T1059.001-encoded-powershell/](../../../../edr/02-detections/T1059.001-encoded-powershell/)

**MITRE ATT&CK: [T1059.001 - Command and Scripting Interpreter: PowerShell](https://attack.mitre.org/techniques/T1059/001/)**

## What was run
Atomic Red Team test `T1059.001-17` (PowerShell Command Execution), which runs a
base64, UTF-16LE **EncodedCommand**. Decoding the captured command line revealed
layered obfuscation:

```
& (gcm ('ie{0}' -f 'x')) ("Wr"+"it"+"e-H"+"os"+"t 'Hello, from PowerShell!'")
```

Four techniques in one line: `-EncodedCommand`, alias resolution (`gcm 'iex'`),
format-string construction (`'ie{0}' -f 'x'`), and string concatenation. Parent
process was `cmd.exe`.

## Telemetry
Sysmon **Event ID 1** (process creation), captured `powershell.exe -e <base64>` with
`ParentImage = cmd.exe`.

![Splunk detection match](screenshots/search.png)

## Detection (SPL)
```
index=wineventlog EventCode=1 Image="*\\powershell.exe"
| rex field=CommandLine "(?i)\s-e(c|nc|ncod|ncodedcommand)?\s+(?<encoded_blob>[A-Za-z0-9+/=]{20,})"
| where isnotnull(encoded_blob)
| table _time, host, User, ParentImage, Image, CommandLine, encoded_blob
```
Requires both an encoded-command flag (every abbreviation of `-EncodedCommand`) and a
following base64 blob, which keeps false positives low.

## Result
Deployed as a scheduled, app-shared alert. **Confirmed firing.**

![Alert triggered](screenshots/alert.png)

## Tuning
Baseline before production: some management tooling legitimately uses encoded
commands, so allow-list known-good parent processes.

Sigma rule: [rule.yml](rule.yml)
