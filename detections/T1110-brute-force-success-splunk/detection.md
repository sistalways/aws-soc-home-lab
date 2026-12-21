# Detection: Brute Force Followed by a Successful Logon (Splunk)

## What it catches
An account that sees many failed logons and then a success from the same source in a short window. That pattern is the signature of a password spray or brute-force attack that eventually worked (MITRE ATT&CK T1110, Brute Force).

This is the Splunk version of the detection. A Wazuh detection for the same technique is in [../T1110-password-spraying](../T1110-password-spraying/writeup.md).

## Data source
Windows Security event logs forwarded from a domain-joined Windows Server 2022 host into Splunk (index `wineventlog`) through a Splunk Universal Forwarder. The ingestion setup is documented in [siem/splunk-windows-ingestion](../../siem/splunk-windows-ingestion/writeup.md).
- EventCode 4625: failed logon
- EventCode 4624 (Logon Type 3, network): successful logon

## The search
```spl
index=wineventlog (EventCode=4625 OR (EventCode=4624 Logon_Type=3)) Source_Network_Address!="-"
| eval outcome=if(EventCode=4625,"fail","success")
| bin _time span=10m
| stats count(eval(outcome="fail")) as fails count(eval(outcome="success")) as successes values(Account_Name) as accounts by _time, Source_Network_Address
| where fails>=5 AND successes>=1
```

### How it works, line by line
- Pull failed logons and network successes that have a real source address (drops the `-` placeholder from local/system events).
- Label each event a fail or a success.
- Bucket events into 10-minute windows.
- For each window and source IP, count fails and successes and collect the account names tried.
- Keep only windows with at least 5 failures and at least 1 success from the same source.

## How I tested it
In my AWS lab I sprayed six fake usernames (alice, bob, carol, dave, erin, frank) at the domain controller over SMB from the Ubuntu host (10.0.5.206) with `smbclient`, then logged in once as a real test account from the same host. The detection returned a single row: source 10.0.5.206, 13 failures and 1 success, listing every account tried. I sprayed fake usernames on purpose so the domain's 5-attempt lockout policy would not lock the real account.

![4625 failed logons](screenshots/04-4625-table.png)
![detection result](screenshots/05-detection-result.png)

I saved it as a scheduled alert (every 15 minutes, trigger when results are greater than 0) and confirmed it fired on its own schedule.

![triggered alert](screenshots/06-triggered-alert.png)

## Tuning and false positives
- A user who fumbles a password several times and then gets in can trip this. Scoping by source IP and requiring 5+ failures reduces that, and the analyst confirms whether the source is a user workstation or an unexpected host.
- Service accounts and scanners with stale credentials can generate steady 4625s; these go on an allowlist once identified.
- Thresholds (5 failures, 10-minute window) are starting points and should be tuned to the environment's real logon noise.

## Why it matters
This is the investigate-then-build loop: I triaged the password-spray activity, understood the logon event pattern, then turned it into a reusable scheduled detection so the next occurrence is caught automatically.
