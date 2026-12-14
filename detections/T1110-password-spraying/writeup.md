# T1110.003 - Password Spraying

## Scenario
Simulated a password-spraying attack against the Windows endpoint, then investigated it in Wazuh as if it were a live alert.

- **MITRE ATT&CK:** T1110.003 Brute Force: Password Spraying
- **Target:** Windows Server 2022 endpoint (win-endpoint)
- **Test account:** a throwaway local user, created and deleted for the test

## Execution
Generated a burst of failed logons followed by a successful one (see attack-commands.md): eight failed attempts for a single account, then one success.

## Detection

### Failed logons and correlation alert
![Failed logons and the multiple-failures correlation alert](screenshots/failed-logons.png)

| Rule ID | Description | Level | Meaning |
|---|---|---|---|
| 60122 | Logon Failure - Unknown user or bad password | 5 | Each individual failed logon (Event ID 4625) |
| 60204 | Multiple Windows Logon Failures | 10 | Correlation rule: a burst of failures in a short window |

Severity escalated from level 5 to level 10 once the failures clustered - how a SOC surfaces a brute-force attempt out of routine noise. The 4625 search shows 8 hits because rule 60204 is in that result with the individual 60122 failures, all on win-endpoint at 19:45.

### The successful logon
![The successful logon following the failures](screenshots/logon-success.png)

| Rule ID | Description | Level | Meaning |
|---|---|---|---|
| 60106 | Windows Logon Success | 3 | The successful logon that followed (Event ID 4624) |

A success immediately after a failure burst is the "they got in" signal. The 4624 search also shows rule 92652 from my Administrator login about ten minutes earlier. That row is my own admin noise, not the spray.

## What was missed / noise
My own earlier admin RDP login triggered rule 92652 ("possible pass-the-hash attack"). Expected admin activity, not an attack - tuning must separate legitimate admin behavior from real threats.

## Tuning
See tuning.md.
