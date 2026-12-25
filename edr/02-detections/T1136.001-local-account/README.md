# T1136.001 — Local Account Creation (LimaCharlie D&R)

| | |
|---|---|
| **MITRE ATT&CK** | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) — Create Account: Local Account |
| **Platform** | Windows (LimaCharlie EDR) |
| **Event source** | `NEW_PROCESS` |
| **Rule** | [`rule.yml`](rule.yml) (`general.local-account-create`) |
| **Also detected in** | Splunk — see [`../../../detections/atomic-red-team-lab/detections/T1136.001-local-account/`](../../../detections/atomic-red-team-lab/detections/T1136.001-local-account/) |

## Why detect this

Creating a new local account is a common way for an attacker to establish
persistence and a backdoor, especially one quietly added to a privileged group.
`net user <name> <pass> /add` is the classic built-in method.

## Detection logic

Fires on `NEW_PROCESS` where **all** hold:

1. **`FILE_PATH` ends with `net.exe` OR `net1.exe`** (case-insensitive).
2. **`COMMAND_LINE` contains `user`**.
3. **`COMMAND_LINE` contains `/add`**.

### Why match both net.exe and net1.exe
When you run `net user ... /add`, `net.exe` immediately hands the work to
`net1.exe`, so a single command produces **two** `NEW_PROCESS` events. Matching
both guarantees the detection fires even if only the `net1.exe` child is seen,
and it is a real triage detail: one account creation can surface as two
detections. In production you would deduplicate on the account name within a
short window.

## Response

Live action is `report`, plus optional `history_dump` enrichment (commented in
`rule.yml`). Mitigation note: disabling the account
(`net user <name> /active:no`) or removing it is the real remediation, but that
is a destructive command best reserved for a high-confidence, reviewed response.

## Test and result

```powershell
net user lcdrtest P@ssw0rd123! /add
net user lcdrtest /delete
```

Result (the rule fired on both the `net.exe` and `net1.exe` processes, across
two test runs):

- **Detection:** `T1136.001 - Local Account Created`
- **Times:** 2026-12-25 21:45:05 and 21:46:13 UTC
- **Host:** `ec2amaz-id7tqrr.lab.local`
- **Command lines:** `net.exe user lcdrtest P@ssw0rd123! /add` and
  `net1.exe user lcdrtest ... /add`

Evidence: `screenshots/detection-fired.png`.

## Tuning notes

- **False positives:** admins and provisioning scripts create accounts. Pair
  this with a higher-severity rule for accounts added **to privileged groups**
  (`net localgroup administrators <name> /add`).
- **Evasion to watch:** PowerShell's `New-LocalUser` and direct API calls do not
  spawn `net.exe`. A companion rule on `New-LocalUser` closes that gap. The
  native Windows event (`WEL` 4720) is a tool-agnostic alternative worth adding.
