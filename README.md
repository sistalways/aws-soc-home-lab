# AWS SOC Home Lab

A hands-on Security Operations Center lab built on AWS, running Wazuh as the SIEM with Windows and Linux endpoints. I use it to practice detection engineering:- run an attack against my own systems, investigate it like a real alert, and document what the detections caught and missed.

## Architecture

- **SIEM:** Wazuh 4.14 all-in-one (manager, indexer, dashboard) on Ubuntu 24.04
- **Endpoints:** Ubuntu 24.04 (Linux) and Windows Server 2022, each running a Wazuh agent
- **Endpoint logging:** Sysmon on Windows for detailed process and command-line telemetry
- **Cloud:** AWS EC2 in a single VPC (10.0.0.0/16), admin access locked to my IP via security groups

```
                 AWS VPC (10.0.0.0/16)
   My IP -RDP/SSH/443-> [ Wazuh server (t3.large) ]
                                  ^   ^
                      agent 1514/1515 | | agent 1514/1515
                                  |   |
          [ Linux endpoint ]──────┘   └──────[ Windows endpoint + Sysmon ]
```

## Detections

| Technique | ATT&CK ID | What it tests | Writeup |
|---|---|---|---|
| Password Spraying | T1110.003 | Multiple failed logons followed by a success | [View](detections/T1110-password-spraying/README.md) |

## Repo layout

- `setup/` — step-by-step build guide (AWS network, Wazuh, agents, Sysmon)
- `configs/` — sanitized configuration snippets
- `detections/` — one folder per attack, named by ATT&CK ID, with commands, the rules that fired, and screenshots
- `tuning/` — detection-improvement ideas
- `docs/` — architecture notes and diagram

## Tools

AWS EC2 · Wazuh · Sysmon · MITRE ATT&CK · KQL/DQL · Windows Event Logs

## Cost note

Built on the AWS free tier. Instances are stopped when not in use to stay within credits.
