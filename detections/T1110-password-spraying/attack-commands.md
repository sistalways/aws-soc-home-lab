# Attack commands

Run on the Windows endpoint (PowerShell, Administrator). A throwaway local account is created first, then removed in cleanup.

## Setup
    net user testuser <password> /add

## Simulated spray (failed logons, Event ID 4625)
    1..8 | ForEach-Object { net use \\localhost\IPC$ /user:testuser "WrongPass$_" 2>$null }

## Successful logon (Event ID 4624)
    net use \\localhost\IPC$ /user:testuser "<password>"
    net use \\localhost\IPC$ /delete

## Cleanup
    net user testuser /delete

Note: this uses a local SMB loopback, so the source is localhost. A remote version (e.g. NetExec from the Linux endpoint) produces the same detection with an external source IP.
