# Day 6: LimaCharlie EDR Deployment

**Goal:** stand up a cloud EDR across the lab, subscribe to a managed detection
ruleset, and confirm telemetry and detections flow from both a Windows and a
Linux host. This closes the "no hands-on EDR" gap that most entry-level SOC
candidates have.

## What was built

- Created a LimaCharlie organization (`aws-soc-home-lab`, US region, free tier).
- Generated an **installation key** (treated as a secret, kept out of this repo
  and out of every screenshot).
- Installed the sensor on two hosts:
  - **Windows DC** (`ec2amaz-id7tqrr.lab.local`): ran the installer as admin
    with the key (`.\lc_sensor.exe -i <KEY>`); it runs as a Windows service.
  - **Ubuntu server** (`10.0.5.206`): installed the Linux sensor
    (`sudo ./lc_sensor -d <KEY>`); it runs as a daemon.
- Subscribed the org to the **Soteria EDR managed ruleset**, a maintained set
  of community detections, so there is a baseline of coverage from day one.

## Validation

### Sensors online, both platforms
Both sensors reported in and showed as connected in the console
(see `screenshots/sensor-connected.png`).

### Managed detection pipeline works end to end
LimaCharlie's built-in onboarding test raised a real detection on **each**
host, which proves telemetry collection and rule evaluation are working on
both platforms:

| Time (UTC) | Host | Event that triggered |
|------------|------|----------------------|
| 2026-12-25 20:36 | `ec2amaz-id7tqrr.lab.local` (Windows) | `cmd.exe /c echo limacharlie-onboarding-test` |
| 2026-12-25 20:40 | `ip-10-0-5-206` (Linux) | `/bin/echo limacharlie-onboarding-test` |

See `screenshots/cross-platform-onboarding-detections.png`.

### Live telemetry and live response
The sensor timeline streams process, network, DNS, file, and registry events
live. The console's live-response feature can run commands back down to the
host (for example `os_processes` to pull the current process list), which is
two-way control, not just logging.

## Managed EDR vs. the hand-built SIEM

| | LimaCharlie (EDR) | Splunk (SIEM) |
|---|---|---|
| Data source | Endpoint agent, streamed live | Logs shipped by Universal Forwarder |
| Visibility | Process spawn, with full parent/child tree | Windows event logs, Sysmon |
| Detection authoring | D&R rules (YAML) | SPL saved searches / alerts |
| Response | Can act on the host (kill, isolate, pull data) | Alert only |
| Setup effort | Sensor install + key | Indexer, forwarder, add-ons, index config |

Running both is deliberate: the SIEM is the system of record for correlation
across sources; the EDR is the fast, host-level eyes that can respond. Day 7
builds a custom detection on top of this EDR.

## Housekeeping

- The installation key is a secret. It is not in this repo or any screenshot.
- EC2 instances are stopped when not in use to avoid charges.
