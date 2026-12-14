# Tuning notes - T1110.003 Password Spraying

## Detection improvement
Create a higher-priority alert when rule 60204 (multiple failures) is followed by rule 60106 (success) on the same account within a short window (e.g. 5 minutes).

## False-positive management
- My own admin RDP login fired rule 92652. Allowlist known admin accounts and source hosts.
- Baseline normal failed-logon volume per account before setting thresholds.

## Next steps
- Re-run remotely (NetExec from the Linux endpoint) to capture an external source IP.
- Add a dashboard panel tracking failed-logon counts per account over time.
