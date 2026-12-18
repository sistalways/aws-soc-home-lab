# AWS SOC Home Lab

I use this AWS lab to practice detection engineering, alert investigation, vulnerability management, and Windows/Active Directory hardening. I ran a password spray and investigated it in Wazuh, scanned both endpoints with Nessus and verified the fixes in two remediation rounds, and promoted the Windows Server 2022 endpoint to a domain controller for `lab.local` with an account lockout policy and a logon banner.

## Architecture

- **SIEM:** Wazuh 4.14 all-in-one (manager, indexer, dashboard) on Ubuntu 24.04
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
          [ Linux endpoint ]──────┘   └──────[ Windows Server endpoint + Sysmon, DC for lab.local ]
```

## Work in this lab

### Detections

| Activity | ATT&CK ID | What it shows | Writeup |
|---|---|---|---|
| Password spraying | T1110.003 | Multiple failed logons followed by a success | [View](detections/T1110-password-spraying/writeup.md) |

### Vulnerability Management

| Activity | ATT&CK ID | What it shows | Writeup |
|---|---|---|---|
| Nessus remediation, round 1 | T1557.001 | sudo (USN-9804-1) and SMB signing closed. python-pip (USN-9294-1) still open. High 3 to 2, Medium 4 to 3, verified by rescan | [View](vulnerability-management/nessus-round-1-remediation/writeup.md) |
| Nessus remediation, round 2 | | python-pip removed, BHI speculative execution (CVE-2022-0001) closed. SSL cert (plugin 51192) accepted risk. High 2 to 0, Medium 3 to 1, verified by rescan | [View](vulnerability-management/nessus-round-2-remediation/writeup.md) |

### Hardening

| Activity | ATT&CK ID | What it shows | Writeup |
|---|---|---|---|
| Active Directory account lockout and logon banner | M1036 | Lockout after 5 failed logons, and a logon banner GPO. Mitigates T1110 | [View](hardening/M1036-ad-account-lockout-gpo/writeup.md) |

## How the pieces connect

I detected a password spray in Wazuh: eight failed logons for one account, then a success, with rule 60204 raising the Event ID 4625 burst. The lockout policy would have locked that account after the fifth failure. Password spraying is designed to stay under lockout thresholds by trying one or two passwords across many accounts, so the Wazuh alert on a burst of 4625 events is still what surfaces it.

## Skills demonstrated

- Investigated a password spray in Wazuh: Event ID 4625 failures (rule 60122, level 5), the level 10 correlation (rule 60204), and the Event ID 4624 success (rule 60106). Marked rule 92652 on my admin RDP login as a false positive.
- Ran a credentialed Nessus Essentials scan, checked which CVEs in USN-9804-1 apply to Ubuntu 24.04, and closed sudo and SMB signing (T1557.001). The rescan left python-pip (USN-9294-1) open: High 3 to 2, Medium 4 to 3.
- In a second Nessus pass, removed python-pip, closed BHI speculative execution (CVE-2022-0001), and accepted the Nessus SSL certificate (plugin 51192). High went from 2 to 0.
- Promoted the Windows Server 2022 endpoint to a domain controller for `lab.local`, set lockout after 5 failed logons, deployed the logon banner GPO, and verified with `gpresult`, GPMC, and an RDP logon.

## Repo layout

```
aws-soc-home-lab/
├── README.md
├── LICENSE
├── detections/
│   └── <ATTACK-ID-name>/          # e.g. T1110-password-spraying
│       ├── writeup.md
│       ├── attack-commands.md
│       ├── tuning.md
│       └── screenshots/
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

AWS EC2 · Wazuh · Sysmon · Nessus Essentials · Active Directory · Group Policy · MITRE ATT&CK · DQL · Windows Event Logs

## Cost note

Built on the AWS free tier. Instances are stopped when not in use to stay within credits.
