# M1036 - Active Directory Account Lockout and Logon Banner GPOs

## Summary
I promoted the lab's Windows Server 2022 endpoint to a domain controller for a new domain (`lab.local`), created an OU and a test user, and deployed two Group Policy settings: an account lockout and password policy, and a logon warning banner. I verified both with `gpresult`, the Group Policy Management Console, and a fresh RDP logon.

## Scope
- **Host:** Windows Server 2022 EC2 instance (the lab's Windows endpoint), now the domain controller for `lab.local` (NetBIOS `LAB`)
- **Tools:** Active Directory Domain Services, Group Policy Management Console (GPMC), PowerShell (ActiveDirectory and GroupPolicy modules)
- **MITRE ATT&CK:** mitigation M1036 Account Use Policies, against T1110 Brute Force

## What I configured

| Change | Where | Setting |
|---|---|---|
| New domain | AD DS forest | `lab.local`, DNS installed on the DC |
| OU and test user | `OU=LabUsers,DC=lab,DC=local` | `testuser` |
| Password and lockout policy | Default Domain Policy | Minimum length 14, lock out after 5 failed logons for 15 minutes, 15-minute observation window |
| Logon banner | New GPO `Lab-Logon-Banner`, linked to `lab.local` | Caption "Authorized Use Only", text "This system is monitored. Unauthorized access is prohibited." |

Exact commands are in [commands.md](commands.md).

## Evidence

**Both GPOs linked to the domain and enabled**
![GPMC showing Default Domain Policy and Lab-Logon-Banner linked to lab.local](screenshots/01-gpmc-linked-gpos.png)

**Lockout and password policy in effect** (threshold 5, duration and window 15 minutes, minimum length 14, complexity on)
![Get-ADDefaultDomainPasswordPolicy output](screenshots/02-lockout-policy.png)

**Banner shown before logon on a new RDP session**
![Authorized Use Only logon banner](screenshots/03-logon-banner.png)

**`gpresult /r /scope computer` confirmed the policies applied** to the domain controller:
```
OS Configuration:   Primary Domain Controller
Domain Name:        LAB

Applied Group Policy Objects
-----------------------------
    Default Domain Controllers Policy
    Default Domain Policy
    Lab-Logon-Banner
```
The only filtered-out item was the empty Local Group Policy, which is expected.

## Analysis
- **Account lockout** limits how many passwords an attacker can try against one account. In my [password spraying detection](../../detections/T1110-password-spraying/writeup.md), one account took eight failed logons before a success. With this policy, that account would have locked after the fifth failure.
- **Lockout is not enough by itself.** Password spraying is designed to stay under lockout thresholds by trying one or two passwords across many accounts. Lockout slows attackers down, but the Wazuh correlation alert on bursts of 4625 events is still what surfaces a spray. Prevention and detection work together.
- **The logon banner** states that the system is monitored and access is restricted. Many organizations require it by policy, and it supports acceptable-use and legal notice requirements.
- **Default Domain Policy** is the right place for the domain password and lockout policy, because domain account policies only take effect from a GPO linked at the domain level. The banner went in its own GPO so it can be changed or removed without touching account policy.

## Notes
- Future credentialed Nessus scans of this host use `LAB\Administrator`.

## Next steps
- Join a second Windows machine to the domain, so OU-scoped GPOs can target member workstations instead of only the DC.
- Re-run the password spraying test and confirm event 4740 (account locked out) is generated and alerted on in Wazuh.
- Add more hardening GPOs, such as screen lock timeout and audit policy.
