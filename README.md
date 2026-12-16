# AWS SOC Home Lab

I use this AWS lab to practice detection engineering, alert investigation, and vulnerability management. I ran a password spray against my own Windows endpoint and investigated the Wazuh alerts, then scanned both endpoints with Nessus, patched the sudo and SMB signing findings, and verified with a rescan that python-pip stayed open.

## Architecture

- **SIEM:** Wazuh 4.14 all-in-one (manager, indexer, dashboard) on Ubuntu 24.04
- **Endpoints:** Ubuntu 24.04 (Linux) and Windows Server 2022, each running a Wazuh agent
- **Endpoint logging:** Sysmon on Windows for detailed process and command-line telemetry
- **Vulnerability scanning:** Nessus Essentials, credentialed scans of both endpoints
- **Cloud:** AWS EC2 in a single VPC (10.0.0.0/16), admin access locked to my IP via security groups

```
                 AWS VPC (10.0.0.0/16)
   My IP ──RDP/SSH/443──> [ Wazuh server (t3.large) ]
                                  ^   ^
                      agent 1514/1515 | | agent 1514/1515
                                  |   |
          [ Linux endpoint ]──────┘   └──────[ Windows endpoint + Sysmon ]
```

## Skills demonstrated

- Investigated a password spray in Wazuh: individual Event ID 4625 failures (rule 60122, level 5), the level 10 correlation (rule 60204), and the Event ID 4624 success (rule 60106).
- Marked rule 92652 on my own admin RDP login as a false positive, and wrote the tuning change that would tie the failure burst to the success.
- Ran a credentialed Nessus Essentials scan, checked which CVEs in USN-9804-1 apply to Ubuntu 24.04, and confirmed fixes with a rescan.
- Closed the sudo package finding and the unsigned SMB finding (T1557.001). Left python-pip (USN-9294-1) open when the upgrade did not clear it.

## Detections

| Technique | ATT&CK ID | What it tests | Writeup |
|---|---|---|---|
| Password Spraying | T1110.003 | Multiple failed logons followed by a success | [View](detections/T1110-password-spraying/writeup.md) |

## Vulnerability Management

| Activity | Findings fixed | Result | Writeup |
|---|---|---|---|
| Credentialed Nessus scan and remediation | sudo (USN-9804-1, High), SMB signing not required (Medium) | High 3 to 2, Medium 4 to 3, verified by rescan | [View](vulnerability-management/nessus-baseline-remediation/writeup.md) |

## Repo layout

```
aws-soc-home-lab/
├── README.md
├── LICENSE
├── detections/
│   └── <ATTACK-ID-name>/       # e.g. T1053-scheduled-task-persistence
│       ├── writeup.md          # scenario, detection, screenshots, analysis
│       ├── attack-commands.md  # the commands used to run the attack
│       ├── tuning.md           # detection improvements and false-positive notes
│       └── screenshots/        # dashboard evidence
└── vulnerability-management/
    └── <activity-name>/        # e.g. nessus-baseline-remediation
        ├── writeup.md          # scan, prioritization, remediation, verification
        ├── remediation-commands.md
        └── screenshots/
```

Each attack lives in its own folder under `detections/`, named by MITRE ATT&CK ID. New sessions add folders like `T1053-scheduled-task-persistence` or `T1136-account-creation`.

## Tools

AWS EC2 · Wazuh · Sysmon · Nessus Essentials · MITRE ATT&CK · DQL · Windows Event Logs

## Cost note

Built on the AWS free tier. Instances are stopped when not in use to stay within credits.
