# Tuning notes - T1110.003 Password Spraying

## Detection improvement
Add a higher-priority alert when rule 60204 (multiple failures) is followed by rule 60106 (success) on the same account within a short window (for example, 5 minutes).

## False-positive management
- Rule 92652 fired on my own admin RDP login. That was a false positive, not the spray. Allowlist known admin accounts and source hosts.
- Baseline normal failed-logon volume per account before setting thresholds.

## Next steps
- Re-run remotely (NetExec from the Linux endpoint) to capture an external source IP. This test used a localhost SMB loopback.
- Add a dashboard panel tracking failed-logon counts per account over time.
