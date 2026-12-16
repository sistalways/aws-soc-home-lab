# Attack commands

I ran these in PowerShell as Administrator on the Windows endpoint. I created a throwaway local account, used it for the spray, and deleted it at the end. Passwords below are placeholders.

## Setup
I created the local account used for the failed and successful logons.

    net user testuser <password> /add

## Simulated spray (failed logons, Event ID 4625)
I sent eight bad passwords. Each one is a failed logon.

    1..8 | ForEach-Object { net use \\localhost\IPC$ /user:testuser "WrongPass$_" 2>$null }

## Successful logon (Event ID 4624)
I authenticated once with the real password, then dropped the IPC$ session.

    net use \\localhost\IPC$ /user:testuser "<password>"
    net use \\localhost\IPC$ /delete

## Cleanup
I removed the throwaway account.

    net user testuser /delete

This uses a local SMB loopback, so the source is localhost. A remote run (NetExec from the Linux endpoint) produces the same detection with an external source IP.
