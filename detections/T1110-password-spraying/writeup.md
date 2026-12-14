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

The severity jumped from level 5 to level 10 once the failures clustered together. That's the part that matters: one failed login is routine noise, but a burst of them in a short window is what Wazuh escalates so an analyst actually sees it. My 4625 search returned 8 hits because rule 60204 shows up in the results alongside the seven individual 60122 failures, all on win-endpoint at 19:45.

### The successful logon
![The successful logon following the failures](screenshots/logon-success.png)

| Rule ID | Description | Level | Meaning |
|---|---|---|---|
| 60106 | Windows Logon Success | 3 | The successful logon that followed (Event ID 4624) |

The success landing right after the failed burst is the signal I'd care about most as an analyst, since that's the point where a spray actually works. The 4624 search also picked up rule 92652 from my own Administrator login about ten minutes earlier. That one isn't part of the attack, it's my admin activity, and separating it out is exactly the kind of noise a real SOC has to filter.

## What was missed / noise
My own earlier admin RDP login triggered rule 92652 ("possible pass-the-hash attack"). Expected admin activity, not an attack - tuning must separate legitimate admin behavior from real threats.

## Tuning
See tuning.md.
