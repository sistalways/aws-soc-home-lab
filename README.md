# AWS SOC Home Lab

I use this AWS lab to practice detection engineering, alert investigation, vulnerability management, and Windows/Active Directory hardening. I ran a password spray and investigated it in Wazuh, scanned both endpoints with Nessus and verified the fixes in two remediation rounds, and promoted the Windows Server 2022 endpoint to a domain controller for `lab.local` with an account lockout policy and a logon banner. I also stood up Splunk Enterprise on the Ubuntu host and forwarded Windows Security and Sysmon logs with a Universal Forwarder, then built a scheduled brute-force detection. I deployed LimaCharlie cloud EDR across the Windows and Linux hosts and wrote four custom Detection & Response rules.

## Architecture

- **SIEM:** Wazuh 4.14 all-in-one (manager, indexer, dashboard) on Ubuntu 24.04; plus Splunk Enterprise on the Ubuntu endpoint with a Universal Forwarder on the Windows DC sending Security and Sysmon logs
- **Endpoints:** Ubuntu 24.04 (Linux) and Windows Server 2022, each running a Wazuh agent
- **Endpoint logging:** Sysmon on Windows for detailed process and command-line telemetry
- **Identity:** Active Directory domain `lab.local`, with the Windows Server 2022 endpoint as the domain controller
- **Vulnerability scanning:** Nessus Essentials, credentialed scans of both endpoints
- **Cloud:** AWS EC2 in a single VPC (10.0.0.0/16), admin access locked to my IP via security groups

```
                 AWS VPC (10.0.0.0/16)
   My IP ──RDP/SSH/443──> [ Wazuh server (t3.large) ]
                                  ^   ^
                      agent 1514/1515 | | agent 1514/1515
                                  |   |
          [ Linux endpoint + Splunk ]──┘   └──────[ Windows DC + Sysmon, Universal Forwarder ]
```

## Work in this lab

### SIEM / Log Ingestion

| Activity | What it shows | Writeup |
|---|---|---|
| Splunk Windows ingestion | Splunk Enterprise install, Universal Forwarder setup, and Windows Security + Sysmon ingestion into Splunk | [View](siem/splunk-windows-ingestion/writeup.md) |

### Detections

| Activity | ATT&CK ID | What it shows | Writeup |
|---|---|---|---|
| Password spraying | T1110.003 | Multiple failed logons followed by a success | [View](detections/T1110-password-spraying/writeup.md) |
| Brute force followed by a successful logon (Splunk) | T1110 | 5+ failed logons (4625) then a success (4624) from one source, as a scheduled Splunk alert | [View](detections/T1110-brute-force-success-splunk/detection.md) |
| Atomic Red Team detection lab | T1059.001, T1053.005, T1136.001, T1547.001 | 4 validated detections | [View](detections/atomic-red-team-lab/README.md) |

### EDR

LimaCharlie cloud EDR deployment across Windows and Linux, plus four custom Detection & Response rules. Writeup: [edr/README.md](edr/README.md).

### Detection coverage

| Technique | Splunk | LimaCharlie |
|---|---|---|
| T1059.001 | [View](detections/atomic-red-team-lab/detections/T1059.001-encoded-powershell/README.md) | [View](edr/02-detections/T1059.001-encoded-powershell/README.md) |
| T1053.005 | [View](detections/atomic-red-team-lab/detections/T1053.005-scheduled-task/README.md) | [View](edr/02-detections/T1053.005-scheduled-task/README.md) |
| T1136.001 | [View](detections/atomic-red-team-lab/detections/T1136.001-local-account/README.md) | [View](edr/02-detections/T1136.001-local-account/README.md) |
| T1547.001 | [View](detections/atomic-red-team-lab/detections/T1547.001-registry-run-key/README.md) | [View](edr/02-detections/T1547.001-registry-run-key/README.md) |

T1059.001, T1053.005, T1136.001, and T1547.001 are each detected in both Splunk and LimaCharlie.

### Vulnerability Management

| Activity | ATT&CK ID | What it shows | Writeup |
|---|---|---|---|
| Nessus remediation, round 1 | T1557.001 | Prioritized by CVSS, CISA KEV (none listed) and EPSS, then closed sudo (USN-9804-1) and SMB signing; python-pip (USN-9294-1) stayed open. High 3 to 2, Medium 4 to 3, verified by rescan | [View](vulnerability-management/nessus-round-1-remediation/writeup.md) |
| Nessus remediation, round 2 | | Removed python-pip (its fix shipped only in an Ubuntu Pro/ESM build; nothing in the lab used it), closed BHI speculative execution (CVE-2022-0001). SSL cert (plugin 51192) accepted risk. High 2 to 0, Medium 3 to 1, verified by rescan | [View](vulnerability-management/nessus-round-2-remediation/writeup.md) |

### Hardening

| Activity | ATT&CK ID | What it shows | Writeup |
|---|---|---|---|
| Active Directory account lockout and logon banner | M1036 | Lockout after 5 failed logons, and a logon banner GPO. Mitigates T1110 | [View](hardening/M1036-ad-account-lockout-gpo/writeup.md) |

## How the pieces connect

I detected a password spray in Wazuh: eight failed logons for one account, then a success, with rule 60204 raising the Event ID 4625 burst. The lockout policy would have locked that account after the fifth failure. Password spraying is designed to stay under lockout thresholds by trying one or two passwords across many accounts, so the Wazuh alert on a burst of 4625 events is still what surfaces it.

The same pattern is a scheduled Splunk search on the forwarded Security log: at least 5 failures (4625) and one network success (4624, logon type 3) from the same source in 10 minutes. I tested it from the Ubuntu host with six fake usernames, then one real logon, so the 5-attempt lockout would not lock the real account. The search returned 13 failures and 1 success from 10.0.5.206, and the 15-minute alert fired on its own schedule.

## Skills demonstrated

- Investigated a password spray in Wazuh: Event ID 4625 failures (rule 60122, level 5), the level 10 correlation (rule 60204), and the Event ID 4624 success (rule 60106). Marked rule 92652 on my admin RDP login as a false positive.
- Stood up Splunk Enterprise on Ubuntu and a Universal Forwarder on the Windows DC, ingested Security and Sysmon logs into a wineventlog index, and wrote a scheduled SPL detection for a brute force followed by a successful logon (T1110). Worked through a non-root service account, a mis-saved inputs.conf, and a Security-log permission fix.
- Built and validated four Atomic Red Team detections in Splunk (T1059.001, T1053.005, T1136.001, T1547.001), with Sigma rules and screenshots of each search and alert.
- Deployed LimaCharlie cloud EDR on the Windows DC and the Ubuntu host, subscribed to the Soteria managed ruleset, and wrote four custom Detection & Response rules for the same techniques already detected in Splunk.
- Prioritized Nessus findings with CVSS, the CISA KEV catalog and EPSS before remediating. None were listed in KEV. Closed sudo (USN-9804-1) and SMB signing (T1557.001). The rescan left python-pip (USN-9294-1) open: High 3 to 2, Medium 4 to 3.
- In a second Nessus pass, removed python-pip because its fix was Ubuntu Pro (ESM) only and nothing in the lab used it, rather than enabling Ubuntu Pro. Closed BHI speculative execution (CVE-2022-0001) and accepted the Nessus SSL certificate (plugin 51192). High went from 2 to 0.
- Promoted the Windows Server 2022 endpoint to a domain controller for `lab.local`, set lockout after 5 failed logons, deployed the logon banner GPO, and verified with `gpresult`, GPMC, and an RDP logon.

## Repo layout

```
aws-soc-home-lab/
├── README.md
├── LICENSE
├── siem/
│   └── splunk-windows-ingestion/
│       ├── writeup.md
│       └── screenshots/
├── detections/
│   ├── <ATTACK-ID-name>/          # e.g. T1110-password-spraying
│   │   ├── writeup.md
│   │   ├── attack-commands.md
│   │   ├── tuning.md
│   │   └── screenshots/
│   ├── T1110-brute-force-success-splunk/
│   │   ├── detection.md
│   │   ├── brute-force-success.spl
│   │   └── screenshots/
│   └── atomic-red-team-lab/
│       ├── README.md
│       └── detections/
│           └── <ATTACK-ID-name>/   # e.g. T1059.001-encoded-powershell
│               ├── README.md
│               ├── rule.yml
│               └── screenshots/
├── edr/
│   ├── README.md
│   ├── 01-deployment/
│   │   ├── README.md
│   │   └── screenshots/
│   └── 02-detections/
│       └── <ATTACK-ID-name>/   # e.g. T1059.001-encoded-powershell
│           ├── README.md
│           ├── rule.yml
│           └── screenshots/
├── vulnerability-management/
│   ├── nessus-round-1-remediation/
│   │   ├── writeup.md
│   │   ├── remediation-commands.md
│   │   └── screenshots/
│   └── nessus-round-2-remediation/
│       ├── writeup.md
│       ├── remediation-commands.md
│       └── screenshots/
└── hardening/
    └── <MITIGATION-ID-name>/      # e.g. M1036-ad-account-lockout-gpo
        ├── writeup.md
        ├── commands.md
        └── screenshots/
```

## Tools

AWS EC2 · Wazuh · Splunk · SPL · Sysmon · Nessus Essentials · Active Directory · Group Policy · MITRE ATT&CK · DQL · Windows Event Logs · detection engineering · Atomic Red Team · MITRE ATT&CK emulation · Sigma rules · Splunk alerting · LimaCharlie (cloud EDR) · Detection & Response (D&R) rule authoring · cross-platform endpoint telemetry (Windows + Linux) · managed vs. custom detection

## Cost note

Built on the AWS free tier. Instances are stopped when not in use to stay within credits.
