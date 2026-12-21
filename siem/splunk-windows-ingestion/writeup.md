# Splunk SIEM: Windows Log Ingestion

## Summary
I stood up Splunk Enterprise on the Ubuntu host in my AWS lab and forwarded Windows Security and Sysmon logs from the domain controller with a Splunk Universal Forwarder. Along the way I worked through three failures: Splunk 10 refusing to run as root, a config file silently saved with the wrong extension, and the forwarder reading Sysmon but not the Security log. The detection built on top of this data is in [detections/T1110-brute-force-success-splunk](../../detections/T1110-brute-force-success-splunk/detection.md).

## 1. Asset and Scope Inventory

| Asset | Address | Role in this lab |
|---|---|---|
| Ubuntu 24.04 | 10.0.5.206 | Splunk Enterprise 10.9.0.3 indexer and search head |
| Windows Server 2022 (EC2AMAZ-ID7TQRR) | 10.0.13.64 | Domain controller for lab.local; Universal Forwarder source |

The Splunk web UI (port 8000) was reached only through an SSH tunnel and was never exposed to the internet. For log forwarding I allowed TCP 9997 inbound to the Ubuntu host from 10.0.13.64/32 only. The temporary rule was removed after testing.

![Splunk home](screenshots/01-splunk-home.png)


## 2. Installing Splunk Enterprise
I installed the Splunk Enterprise .deb on the Ubuntu host, created a dedicated `wineventlog` index (Events, 5 GB cap) for the Windows data, and enabled a receiver on TCP 9997.

![wineventlog index](screenshots/02-wineventlog-index.png)

**What went wrong #1: Splunk 10 will not run as root.** The first start exited with "Running Splunk Enterprise as root is not supported." I created a dedicated `splunk` service account, changed ownership of the install to it, and started Splunk as that user. Running the SIEM under a non-root service account is the least-privilege approach anyway.

## 3. Forwarding Windows logs
I installed the Splunk Universal Forwarder on the domain controller, pointed it at the indexer (10.0.5.206:9997), and configured an `inputs.conf` to collect the Security log and the Sysmon operational log into the `wineventlog` index.

```ini
[WinEventLog://Security]
disabled = 0
index = wineventlog

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = wineventlog
```

**What went wrong #2: the config file had the wrong name.** No Windows events arrived, though the forwarder's own internal logs did. The forwarder log showed "No stanzas found for scheme WinEventLog in inputs.conf." Listing the config directory showed a 0-byte `inputs.conf` and a 150-byte `inputs.conf.txt`: Notepad had appended `.txt`. The forwarder only reads `inputs.conf`, so it saw an empty file. I removed the empty file, renamed the real one, and restarted.

**What went wrong #3: Sysmon came through but Security did not.** After the fix, Sysmon events arrived but the Security log was still missing. The Universal Forwarder's default service account could read the Sysmon channel but not the Security channel, which needs higher privilege. I changed the SplunkForwarder service to run as LocalSystem and restarted it, and Security events began flowing. A tighter alternative, which I would use in production, is to add the forwarder account to the built-in Event Log Readers group rather than granting LocalSystem.

After these fixes, `index=wineventlog | stats count by source` showed both `WinEventLog:Security` and `WinEventLog:Microsoft-Windows-Sysmon/Operational`.

![stats by source](screenshots/03-stats-by-source.png)

## 4. Production hardening noted
The forwarder log warned that `sslVerifyServerCert` was false and that Splunk's default certificate was in use. That is acceptable in a lab, but in production I would replace the default certificates and enable certificate verification so the forwarder validates the indexer and the traffic cannot be intercepted.

## What I would carry forward
- Read the forwarder's `splunkd.log` first when data does not arrive; it named both the missing-stanza and the permission issues directly.
- Match the service account's privileges to the logs it must read: Sysmon needs little, the Security channel needs more.
- Keep receiver and management ports off the internet; reach the UI over an SSH tunnel.
