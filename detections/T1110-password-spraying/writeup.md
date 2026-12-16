# T1110.003 - Password Spraying

## Summary
I simulated a password spray against my Windows Server 2022 endpoint and investigated it in Wazuh as a live alert. I sent eight failed logons for one throwaway account, then one success. The Event ID 4625 search returned 8 hits: seven rule 60122 failures and the rule 60204 correlation. A separate Administrator login was a false positive on rule 92652.

## Scope
- **Host:** Windows Server 2022 endpoint (win-endpoint)
- **Tool:** Wazuh
- **Account:** throwaway local user `testuser`, created for the test and deleted afterward
- **Time:** the failures were at 19:45. The Administrator login that fired rule 92652 was about ten minutes earlier.
- **MITRE ATT&CK:** T1110.003 Brute Force: Password Spraying

## Methodology / Execution
I ran the test in PowerShell as Administrator on win-endpoint. I created `testuser`, pointed eight bad passwords at `\\localhost\IPC$`, authenticated once with the real password, and deleted the account. The source was localhost because this was an SMB loopback, not a remote host. The commands are in [attack-commands.md](attack-commands.md).

## Findings

| Finding | Host | Level | Evidence | Status |
|---|---|---|---|---|
| Rule 60122, Logon Failure - Unknown user or bad password | win-endpoint | 5 | Event ID 4625. Seven alerts inside the 8-hit search. | Detected |
| Rule 60204, Multiple Windows Logon Failures | win-endpoint | 10 | Correlation of the failure burst at 19:45. Same 4625 search. | Detected |
| Rule 60106, Windows Logon Success | win-endpoint | 3 | Event ID 4624, the success after the failures. | Detected |
| Rule 92652, possible pass-the-hash attack | win-endpoint | Unstated | My Administrator RDP login, about ten minutes before the spray. Same 4624 search. | False positive |

## Evidence

![Failed logons and the multiple-failures correlation alert](screenshots/failed-logons.png)

The Event ID 4625 search on win-endpoint at 19:45. Eight hits: rule 60204 at level 10, plus the seven rule 60122 failures at level 5.

![The successful logon following the failures](screenshots/logon-success.png)

The Event ID 4624 search. Rule 60106 at level 3 is the successful logon. Rule 92652 is my Administrator login about ten minutes earlier, not the spray.

## Analysis
A single failed logon is routine noise. Rule 60122 stays at level 5 for each Event ID 4625. Rule 60204 is the correlation that raises the same activity to level 10 once the failures cluster, which is what puts a spray in front of an analyst.

The event I would escalate is the success immediately after that burst. Rule 60106 is only level 3 on its own. Next to the failures, it is the point where a password for that account worked.

Rule 92652 ("possible pass-the-hash attack") fired on my own earlier admin RDP login. That was expected Administrator activity, not the test, so I treated it as a false positive. Tuning has to separate that admin behavior from a real pass-the-hash attempt.

This run cannot show where an external spray came from. The source was localhost.

## Response / Remediation
I deleted `testuser` after the successful logon so the throwaway account did not remain on the host. Cleanup is in [attack-commands.md](attack-commands.md). The correlation and allowlist changes are still to do. They are written up in [tuning.md](tuning.md).

## Verification
I checked the result in Wazuh. The 4625 search showed the seven failures and the level 10 correlation at 19:45. The 4624 search showed rule 60106 for the success that followed, and rule 92652 for the earlier admin login. I did not re-run the spray from a second host.

## Detection gaps & tuning
- Nothing ties rule 60204 to the following rule 60106 on the same account. I would alert at a higher priority when those two fire on one account inside a short window, for example 5 minutes.
- Rule 92652 needs a way to separate my admin RDP from a real pass-the-hash attempt. I would allowlist known admin accounts and source hosts.
- I have not baselined normal failed-logon volume per account, so this test is not a threshold.
- The alerts have no external source IP. See [tuning.md](tuning.md).

## Recommendations
- Add the rule 60204 then rule 60106 correlation on the same account, within about 5 minutes.
- Allowlist known admin accounts and source hosts so rule 92652 does not fire on my own RDP.
- Baseline failed-logon counts per account before changing the failure threshold.
- Re-run the spray with NetExec from the Linux endpoint, and add a dashboard panel of failed logons per account over time.

## MITRE ATT&CK mapping

| ID | Name | What I observed |
|---|---|---|
| T1110.003 | Brute Force: Password Spraying | Eight failed logons for one account on win-endpoint, then one successful logon |
