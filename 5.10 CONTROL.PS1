
# Access this computer from the network         *Administrators*, *Authenticated Users*  
# Allow log on locally                          *Administrators*                         
# Allow log on through Remote Desktop Services   *Administrators*, *Remote Desktop Users* 
# Deny access to this computer from the network *Guests*, *Local account*                
# Deny log on locally                            *Guests*                                 
# Deny log on through Remote Desktop Services    *Guests*                                 
# Log on as a service                          *Authorized service accounts only*       
# Log on as a batch job                         *Scheduled-task-only accounts*           





# Prevent printer driver installation
Set-ItemProperty "HKLM:\Software\Policies\Microsoft\Windows NT\Printers" -Name "RestrictDriverInstallationToAdministrators" -Value 1 -Type DWord -Force

# Remove anonymous share access
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -Name "NullSessionShares" -Value "" -Type MultiString -Force

# Disable Everyone-includes-anonymous
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "EveryoneIncludesAnonymous" -Value 0 -Type DWord -Force

# Export current security policy
secedit /export /cfg C:\secpolicy.inf

# Harden the exported policy
$policy = Get-Content C:\secpolicy.inf

($policy `
 -replace 'SeNetworkLogonRight.*','SeNetworkLogonRight = Administrators, Authenticated Users' `
 -replace 'SeInteractiveLogonRight.*','SeInteractiveLogonRight = Administrators' `
 -replace 'SeRemoteInteractiveLogonRight.*','SeRemoteInteractiveLogonRight = Administrators, Remote Desktop Users' `
 -replace 'SeDenyNetworkLogonRight.*','SeDenyNetworkLogonRight = Guests, Local account' `
 -replace 'SeDenyInteractiveLogonRight.*','SeDenyInteractiveLogonRight = Guests' `
 -replace 'SeDenyRemoteInteractiveLogonRight.*','SeDenyRemoteInteractiveLogonRight = Guests' `
) | Set-Content C:\secpolicy_hardened.inf

# Apply hardened configuration
secedit /configure /db secedit.sdb /cfg C:\secpolicy_hardened.inf /overwrite
