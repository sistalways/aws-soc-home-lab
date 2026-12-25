# Detection Engineering with Atomic Red Team

Also detected in EDR: [T1059.001](../../edr/02-detections/T1059.001-encoded-powershell/), [T1053.005](../../edr/02-detections/T1053.005-scheduled-task/), [T1136.001](../../edr/02-detections/T1136.001-local-account/), [T1547.001](../../edr/02-detections/T1547.001-registry-run-key/).

Running MITRE ATT&CK techniques against a Windows lab, validating the telemetry in
Splunk, and writing a deployed, confirmed-firing detection for each. Four detections
built, every one validated against live attack telemetry (screenshots in each folder).

## Why this matters
A detection is only trustworthy once you have seen it fire on the exact behavior it is
meant to catch. This project closes that loop end to end: generate a known technique,
find its telemetry, write a rule, deploy it as a scheduled alert, and prove it
triggers, the same loop a real SOC runs for every detection it ships.

## Lab environment
- **Windows Server 2022** domain controller (`lab.local`) with **Sysmon** and a
  **Splunk Universal Forwarder** shipping Security and Sysmon logs.
- **Ubuntu 24.04** host running **Splunk Enterprise** (indexer + search head), index `wineventlog`.
- **Atomic Red Team** (Red Canary) for technique execution.

## Method
For each technique: run with Atomic Red Team, locate the telemetry in Splunk, write a
detection search, save it as a scheduled app-shared alert (5-minute cadence, trigger on
results > 0), then re-run the technique and confirm the alert fires.

## Detections
| Detection | MITRE ID | Data source | Writeup |
|---|---|---|---|
| Encoded PowerShell Execution | T1059.001 | Sysmon EID 1 | [detections/T1059.001-encoded-powershell](detections/T1059.001-encoded-powershell/README.md) |
| Suspicious Scheduled Task Creation | T1053.005 | Sysmon EID 1 | [detections/T1053.005-scheduled-task](detections/T1053.005-scheduled-task/README.md) |
| Local Account Creation | T1136.001 | Security EID 4720 | [detections/T1136.001-local-account](detections/T1136.001-local-account/README.md) |
| Registry Run Key Persistence | T1547.001 | Sysmon EID 13 | [detections/T1547.001-registry-run-key](detections/T1547.001-registry-run-key/README.md) |

Each folder contains the writeup, its Sigma rule (`rule.yml`), and screenshots of the
Splunk detection match and the alert firing.

## Findings and lessons
Working the loop surfaced several real-world gaps, the kind an analyst is expected to
notice and fix:
1. **AMSI blocked the install download-cradle.** The `IEX (IWR ...)` bootstrap was
   stopped by Defender's AMSI, a correct detection of a classic download-and-execute
   pattern. Atomics were installed as files instead.
2. **On-write AV quarantine.** Defender quarantined known test-malware inside the
   atomics archive on extraction; a scoped, lab-only exclusion was used and then removed.
3. **Scheduled-task event 4698 not logged** ("Audit Other Object Access Events"
   disabled), so task creation was only visible via Sysmon process creation.
4. **Group-membership event 4732 not logged** ("Audit Security Group Management"
   disabled), hiding the privilege escalation in the account-creation test.
5. **`Splunk_TA_windows` add-on absent**, so Windows Security fields were not parsed;
   worked around with `rex`. Production fix: install the add-on for CIM extraction.

## Tuning
These rules are validated but not production-tuned. Each would need baselining before
deployment, for example allow-listing known-good parent processes and software
installers to suppress benign encoded-command, scheduled-task, and run-key activity.
