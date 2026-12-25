# T1053.005 — Scheduled Task Creation (LimaCharlie D&R)

| | |
|---|---|
| **MITRE ATT&CK** | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) — Scheduled Task/Job: Scheduled Task |
| **Platform** | Windows (LimaCharlie EDR) |
| **Event source** | `NEW_PROCESS` |
| **Rule** | [`rule.yml`](rule.yml) (`general.scheduled-task-create`) |
| **Also detected in** | Splunk — see [`../../../detections/atomic-red-team-lab/detections/T1053.005-scheduled-task/`](../../../detections/atomic-red-team-lab/detections/T1053.005-scheduled-task/) |

## Why detect this

Scheduled tasks are a top persistence and privilege-abuse technique: an attacker
registers a task that re-launches their payload on logon, on a timer, or as
SYSTEM. `schtasks.exe /create` is the built-in way to do it, so watching for
that process spawning is a direct, reliable signal.

## Detection logic

Fires on any `NEW_PROCESS` where **both** hold:

1. **`FILE_PATH` ends with `schtasks.exe`** (case-insensitive).
2. **`COMMAND_LINE` contains `/create`**.

The base rule catches all task creation. For production noise reduction, a
commented `matches` line in `rule.yml` narrows to the high-risk flags (`/ru
system`, `/sc onlogon|onstart`, `/tr cmd|powershell`), the same suspicious-flag
logic used in the Splunk version.

## Response

Live action is `report`. A non-destructive `history_dump` enrichment is included
(commented) in `rule.yml`. Note on mitigation: by the time the rule evaluates,
`schtasks` may have already registered the task, so killing the process does not
reliably remove it. True remediation is deleting the task
(`schtasks /delete /tn <name> /f`), which should be a deliberate, high-confidence
response, not a blanket auto-action.

## Test and result

```powershell
schtasks /create /tn "lc-dr-test" /tr "cmd.exe /c echo test" /sc onlogon /ru system
schtasks /delete /tn "lc-dr-test" /f
```

Result:

- **Detection:** `T1053.005 - Scheduled Task Created`
- **Time:** 2026-12-25 21:36:43 UTC
- **Host:** `ec2amaz-id7tqrr.lab.local`
- **Command line:** `schtasks.exe /create /tn lc-dr-test /tr "cmd.exe /c echo test" ...`

Evidence: `screenshots/detection-fired.png`.

## Tuning notes

- **False positives:** legitimate software and admins create scheduled tasks
  (updaters, backups, GPO). Tune with the suspicious-flag match, or allow-list
  known-good task names and parent processes.
- **Evasion to watch:** tasks can also be created via PowerShell
  (`Register-ScheduledTask`) or the Task Scheduler COM API, which do not spawn
  `schtasks.exe`. A companion rule on `Register-ScheduledTask` closes that gap.
