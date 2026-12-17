# Commands

## Promote the server to a domain controller
```powershell
# Check whether the server is already in a domain
(Get-CimInstance Win32_ComputerSystem).PartOfDomain

Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSForest -DomainName "lab.local" -DomainNetbiosName "LAB" -InstallDns `
  -SafeModeAdministratorPassword (Read-Host -AsSecureString "DSRM password") -Force
# The server reboots; sign back in as LAB\Administrator
```

## OU and test user
```powershell
New-ADOrganizationalUnit -Name "LabUsers"
New-ADUser -Name "Test User" -SamAccountName testuser -Path "OU=LabUsers,DC=lab,DC=local" `
  -AccountPassword (Read-Host -AsSecureString "Test user password") -Enabled $true
```

## Password and lockout policy (Default Domain Policy)
```powershell
Set-ADDefaultDomainPasswordPolicy -Identity lab.local -MinPasswordLength 14 `
  -LockoutThreshold 5 -LockoutDuration 00:15:00 -LockoutObservationWindow 00:15:00
Get-ADDefaultDomainPasswordPolicy
```

## Logon banner GPO
```powershell
New-GPO -Name "Lab-Logon-Banner" | New-GPLink -Target "DC=lab,DC=local"
Set-GPRegistryValue -Name "Lab-Logon-Banner" -Key "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System" `
  -ValueName "legalnoticecaption" -Type String -Value "Authorized Use Only"
Set-GPRegistryValue -Name "Lab-Logon-Banner" -Key "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System" `
  -ValueName "legalnoticetext" -Type String -Value "This system is monitored. Unauthorized access is prohibited."
gpupdate /force
```

## Verify
```powershell
gpresult /r /scope computer   # Lab-Logon-Banner and Default Domain Policy under Applied Group Policy Objects
gpmc.msc                      # lab.local > Linked Group Policy Objects
```
Then sign out and reconnect over RDP to see the banner before logon.
