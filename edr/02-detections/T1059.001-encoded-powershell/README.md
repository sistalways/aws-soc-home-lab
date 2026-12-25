# T1059.001 — Encoded PowerShell Command (LimaCharlie D&R)

| | |
|---|---|
| **MITRE ATT&CK** | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) — Command and Scripting Interpreter: PowerShell |
| **Platform** | Windows (LimaCharlie EDR) |
| **Event source** | `NEW_PROCESS` |
| **Rule** | [`rule.yml`](rule.yml) (`general.encoded-powershell`) |
| **Also detected in** | Splunk — see [`../../../detections/atomic-red-team-lab/detections/T1059.001-encoded-powershell/`](../../../detections/atomic-red-team-lab/detections/T1059.001-encoded-powershell/) |

## Why detect this

Attackers pass PowerShell a base64-encoded command (`-EncodedCommand`, often
abbreviated `-enc` or `-e`) to hide the real payload from quick command-line
inspection and from analysts skimming logs. The technique shows up constantly
in commodity malware, Cobalt Strike, and living-off-the-land intrusions. The
encoded string still has to appear on the command line of a `powershell.exe`
process, which is exactly what an EDR sees the instant the process spawns.

## Detection logic

The rule evaluates every `NEW_PROCESS` event and fires when **both** are true:

1. **`FILE_PATH` ends with `powershell.exe`** (case-insensitive) — the process
   is PowerShell, wherever it lives on disk.
2. **`COMMAND_LINE` matches** `(?i)\s-e(c|nc|ncod|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}`
   — an encoded-command flag in any of its short forms, followed by a base64
   blob of at least 20 characters.

Requiring both keeps noise down: an encoded blob alone, or `powershell.exe`
alone, will not fire. The 20-character floor skips trivial, harmless strings.

## Response

The live rule uses `report`, which raises a detection in the console. A
non-destructive enrichment response is included (commented) in `rule.yml`:
`history_dump` auto-attaches the sensor's recent event history to the
detection so triage starts with context already in hand. More aggressive
responses exist in LimaCharlie (kill the process tree, isolate the host); they
are deliberately left off in a lab, but are the natural next step for a
high-confidence rule in production.

## Test and result

A benign encoded command was run on the DC to generate a real matching event:

```powershell
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Host 'LC D&R test'"))
powershell.exe -EncodedCommand $enc
```

The rule fired immediately:

- **Detection:** `T1059.001 - Encoded PowerShell Command`
- **Rule:** `general.encoded-powershell`
- **Time:** 2026-12-25 21:13:49 UTC
- **Host:** `ec2amaz-id7tqrr.lab.local` (10.0.13.64)
- **User:** `LAB\Administrator`
- **Process tree:** `powershell.exe` (interactive shell) spawned
  `powershell.exe -EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAAgACcATABDACAARAAmAFIAIAB0AGUAcwB0ACcA`
- **Decoded payload:** `Write-Host 'LC D&R test'` (UTF-16LE base64, confirming
  the detection caught the real command)

Evidence: `screenshots/detection-fired.png`.

## Tuning notes

- **Known false positives:** some legitimate software (certain installers, GPO
  logon scripts, management agents) legitimately uses `-EncodedCommand`. Tune
  by allow-listing known-good parent processes or paths rather than loosening
  the match.
- **Evasion to watch:** attackers may shorten or pad the blob, or use other
  obfuscation (string concatenation, `-e` with mixed case). The case-insensitive
  flag match and short-form alternation cover the common variants; heavier
  obfuscation is a job for a complementary rule, not this one.
- **Blob threshold:** 20 characters is a balance. Lower it and benign short
  encoded strings slip in; raise it and you miss compact payloads.

## SIEM + EDR coverage

This same technique is detected in Splunk via SPL
([`../../../detections/atomic-red-team-lab/detections/T1059.001-encoded-powershell/`](../../../detections/atomic-red-team-lab/detections/T1059.001-encoded-powershell/)).
Covering one technique in both a SIEM and an EDR, authored by hand in each
tool's own language, is detection-in-depth: if one data source is delayed or
missing, the other still catches it.
