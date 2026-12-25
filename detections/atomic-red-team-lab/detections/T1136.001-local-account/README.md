# Local Account Creation

Also detected in EDR: [../../../../edr/02-detections/T1136.001-local-account/](../../../../edr/02-detections/T1136.001-local-account/)

**MITRE ATT&CK: [T1136.001 - Create Account: Local Account](https://attack.mitre.org/techniques/T1136/001/)**

## What was run
Atomic Red Team tests `T1136.001-4` and `-8`, which created local accounts
(`T1136.001_CMD`, `T1136.001_Admin`) via `net user /add`.

## Telemetry
Security **Event ID 4720** (a user account was created), plus the `net.exe` process.

**Two findings:**
1. Security **Event ID 4732** ("member added to a security-enabled local group") did
   **not** log, so the admin-group addition from test 8 was invisible. "Audit Security
   Group Management" is disabled. This is the prerequisite for the strongest version of
   this detection (account created, then escalated to Administrator).
2. The `Splunk_TA_windows` add-on was absent, so Windows fields (`TargetUserName`, etc.)
   were not parsed. Fields were extracted with `rex` as a stopgap; the production fix is
   to install the add-on for CIM field extraction.

![Splunk detection match](screenshots/search.png)

## Detection (SPL)
On a server, new local account creation is rare and high-signal:
```
index=wineventlog EventCode=4720
| rex field=_raw "New Account:\s+Security ID:\s+\S+\s+Account Name:\s+(?<new_account>\S+)"
| rex field=_raw "Subject:\s+Security ID:\s+\S+\s+Account Name:\s+(?<created_by>\S+)"
| table _time, host, new_account, created_by
```
Designed (blind until 4732 auditing is enabled): correlate a new account (4720)
followed shortly by an admin-group add (4732) for the same user.

## Result
Deployed as a scheduled, app-shared alert. **Confirmed firing.**

![Alert triggered](screenshots/alert.png)

## Tuning
Legitimate onboarding and IT tooling create accounts; scope to servers or off-hours
and allow-list provisioning systems before production.

Sigma rule: [rule.yml](rule.yml)
