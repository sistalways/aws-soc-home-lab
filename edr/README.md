# Endpoint Detection & Response (LimaCharlie)

This section covers deploying a cloud EDR across the lab's hosts, then writing
custom Detection & Response (D&R) rules on top of it. It is the endpoint-agent
counterpart to the hand-built Splunk pipeline in [`../detections/`](../detections/):
the same attacker techniques, caught a second way.

## Platform

**LimaCharlie** cloud EDR (org `aws-soc-home-lab`, US region, free tier).
A lightweight sensor runs on each host and streams full endpoint telemetry
(process, network, DNS, file, registry) to the cloud, where managed rules and
my own D&R rules evaluate every event in near real time. The console also
supports live response (running commands back down to the host).

## Hosts under EDR

| Host | OS | Internal IP | Role |
|------|-----|-------------|------|
| `ec2amaz-id7tqrr.lab.local` | Windows Server 2022 | 10.0.13.64 | Domain controller (`lab.local`) |
| `ip-10-0-5-206` | Ubuntu 24.04 | 10.0.5.206 | Splunk Enterprise server |

Cross-platform coverage (Windows + Linux) from a single console.

## Contents

- [`01-deployment/`](01-deployment/) — Day 6: sensor deployment, managed-rule
  subscription, telemetry validation across both hosts.
- [`02-detections/`](02-detections/) — custom D&R rules I authored, one folder
  per technique, each with the rule, a writeup, and evidence.
  - [`T1059.001-encoded-powershell/`](02-detections/T1059.001-encoded-powershell/)
    — detect base64-encoded PowerShell execution.
  - [`T1053.005-scheduled-task/`](02-detections/T1053.005-scheduled-task/)
    — detect scheduled-task creation (`schtasks.exe /create`).
  - [`T1136.001-local-account/`](02-detections/T1136.001-local-account/)
    — detect local account creation (`net user /add`).
  - [`T1547.001-registry-run-key/`](02-detections/T1547.001-registry-run-key/)
    — detect Run/RunOnce registry persistence (`reg.exe add`).

## Why this matters

A SIEM (Splunk) tells you what happened after logs are shipped and indexed.
An EDR sees the process the moment it spawns and can act on the host. Running
both, and writing detections for each, is how a real SOC covers a technique in
depth. **All four techniques in this section are detected in both Splunk and
LimaCharlie**, each rule authored by hand in that tool's own language, which is
detection-in-depth.
