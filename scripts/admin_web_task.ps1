# Install (or remove) the UNPRIVILEGED web half of the admin server.
#
# Why: the admin server's web code used to run as the logged-on user, next to the GitHub token
# and the school password (Windows keyring). A bug in the web code would have exposed all of it.
# After this script the web code runs as LOCAL SERVICE and holds no secrets; the gates, sessions
# and approvals stay in the user's own process (task AdminServer). They talk over 127.0.0.1.
#
# What it sets up (docs/ADMIN_SERVER.md, "privilege split"):
#   %ProgramFiles%\sync-note-web\web.py    a copy of src\syncnote\admin_server\web.py
#   %ProgramFiles%\sync-note-web\.python   its own Python (pinned + verified by bootstrap_python.ps1)
#   %ProgramFiles%\sync-note-web\link      owner: modify, this ONE task: read, nobody else
#   task "\Sync Note\AdminWeb"             LOCAL SERVICE, own task SID, all privileges but one removed
#   firewall                               in: tailnet only; out: blocked (loopback is not filtered)
#   the repo folder (and -Deny folders)    this task is denied access
#
# Usage (needs admin; self-elevates). Sign out and in afterwards:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\admin_web_task.ps1
#   ... -Deny "D:\sync-note-data"   also deny the data folder (several: separate with |)
#   ... -Remove                     back to one process

param([switch]$Remove, [switch]$NoElevate, [string]$Owner = "", [string]$Deny = "")

$ErrorActionPreference = "Stop"
$Folder = "\Sync Note"
$Name = "AdminWeb"
$Full = "$Folder\$Name"
$Repo = Split-Path -Parent $PSScriptRoot
$Root = Join-Path $env:ProgramFiles "sync-note-web"
$Link = Join-Path $Root "link"
$Py = Join-Path $Root ".python\python\python.exe"
$RuleIn = "SyncNote-AdminWeb-In"
$RuleOut = "SyncNote-AdminWeb-Out"

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
# The owner is whoever runs the admin server: remember them BEFORE UAC may switch to another account.
if (-not $Owner) { $Owner = $id.User.Value }
if ($Owner -notmatch '^S-1-5-21(-\d+){4}$' -and $Owner -notmatch '^S-1-12-1(-\d+){4}$') {
    Write-Host "Run this from the account that runs the admin server (got $Owner)."; exit 1
}
$admin = ([Security.Principal.WindowsPrincipal]$id).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    if ($NoElevate) { Write-Host "Administrator rights are needed."; exit 1 }
    $argv = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"", "-NoElevate", "-Owner", $Owner)
    if ($Remove) { $argv += "-Remove" }
    if ($Deny) { $argv += @("-Deny", "`"$($Deny.TrimEnd('\'))`"") }
    try {
        $p = Start-Process powershell.exe -Verb RunAs -ArgumentList $argv -Wait -PassThru
    } catch { Write-Host "UAC was declined: $($_.Exception.Message)"; exit 1 }
    if ($p.ExitCode -eq 0) { Write-Host "Done. Sign out and in again to restart the admin server." }
    else { Write-Host "Failed (exit $($p.ExitCode))." }
    exit $p.ExitCode
}

function Invoke-Icacls([string[]]$IcaclsArgs) {
    & icacls.exe @IcaclsArgs /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed ($LASTEXITCODE): $($IcaclsArgs -join ' ')" }
}

$denied = @(@($Repo) + @($Deny -split '\|') | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') })
foreach ($d in $denied) {
    if ($d.Length -le 3 -or -not (Test-Path -LiteralPath $d -PathType Container)) {
        Write-Host "Not a folder that can be denied: $d"; exit 1
    }
}

$svc = New-Object -ComObject Schedule.Service
$svc.Connect()
try { $folderObj = $svc.GetFolder($Folder) } catch { $folderObj = $svc.GetFolder("\").CreateFolder($Folder) }

function Get-TaskSid {
    $text = (& schtasks.exe /showsid /tn $Full | Out-String)
    if ($text -match 'S-1-5-87(-\d+)+') { return $Matches[0] }
    throw "Could not read the task SID of $Full"
}

function Remove-Web {
    try { $folderObj.GetTask($Name).Stop(0) } catch {}
    try { $folderObj.DeleteTask($Name, 0) } catch {}
    Get-NetFirewallRule -Name $RuleIn, $RuleOut -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    # Only processes started from OUR python.exe.
    Get-Process -Name python -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Py } | Stop-Process -Force
}

if ($Remove) {
    $sid = Get-TaskSid
    foreach ($d in $denied) { Invoke-Icacls @($d, "/remove:d", "*$sid") }
    Remove-Web
    if (Test-Path -LiteralPath $Root) { Remove-Item -LiteralPath $Root -Recurse -Force }
    Write-Host "Removed $Full"
    exit 0
}

try {
    Remove-Web
    # web.py is what switches the admin server to split mode, so it goes in LAST.
    Remove-Item -LiteralPath (Join-Path $Root "web.py") -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $Root | Out-Null
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "bootstrap_python.ps1") -Repo $Repo -Dest $Root
    if (-not (Test-Path -LiteralPath $Py)) { throw "Python was not installed into $Root" }
    # Files moved in from TEMP keep the user's rights: take ownership and go back to the Program Files rules.
    $pyDir = Join-Path $Root ".python"
    Invoke-Icacls @($pyDir, "/setowner", "*S-1-5-32-544", "/T")
    Invoke-Icacls @($pyDir, "/reset", "/T")

    # ProcessTokenSidType: a SID for this task alone. RequiredPrivileges: everything else is removed from the token.
    $arg = [Security.SecurityElement]::Escape("-I -B `"$Root\web.py`" `"$Link`"")
    $xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Sync Note: the web half of the admin server. No secrets, no rights; it only passes requests to the task AdminServer.</Description></RegistrationInfo>
  <Triggers>
    <BootTrigger><Repetition><Interval>PT5M</Interval></Repetition><Enabled>true</Enabled></BootTrigger>
  </Triggers>
  <Principals><Principal id="Author">
    <UserId>S-1-5-19</UserId>
    <ProcessTokenSidType>Unrestricted</ProcessTokenSidType>
    <RequiredPrivileges><Privilege>SeChangeNotifyPrivilege</Privilege></RequiredPrivileges>
  </Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Hidden>true</Hidden>
  </Settings>
  <Actions Context="Author"><Exec>
    <Command>$([Security.SecurityElement]::Escape($Py))</Command>
    <Arguments>$arg</Arguments>
  </Exec></Actions>
</Task>
"@
    # SYSTEM, Administrators: full. Authenticated Users: read + run.
    $sddl = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;AU)"
    $folderObj.RegisterTask($Name, $xml, 6, "S-1-5-19", $null, 5, $sddl) | Out-Null
    $sid = Get-TaskSid

    New-Item -ItemType Directory -Force -Path $Link | Out-Null
    Invoke-Icacls @($Link, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F",
        "*${Owner}:(OI)(CI)M", "*${sid}:(OI)(CI)RX")
    foreach ($d in $denied) { Invoke-Icacls @($d, "/deny", "*${sid}:(OI)(CI)F") }

    New-NetFirewallRule -Name $RuleIn -DisplayName "Sync Note admin web (tailnet only)" -Direction Inbound `
        -Action Allow -Program $Py -Protocol TCP -RemoteAddress "100.64.0.0/10" | Out-Null
    New-NetFirewallRule -Name $RuleOut -DisplayName "Sync Note admin web (no outgoing)" -Direction Outbound `
        -Action Block -Program $Py -RemoteAddress "1.0.0.0-126.255.255.255", "128.0.0.0-223.255.255.255",
        "2000::/3", "fc00::/7", "fe80::/10" | Out-Null

    Copy-Item -LiteralPath (Join-Path $Repo "src\syncnote\admin_server\web.py") -Destination (Join-Path $Root "web.py") -Force
    $folderObj.GetTask($Name).Run($null) | Out-Null
} catch {
    Write-Host "Failed: $($_.Exception.Message)"
    # Half an install must not stay behind: without web.py the admin server keeps working as before.
    Remove-Web
    Remove-Item -LiteralPath (Join-Path $Root "web.py") -Force -ErrorAction SilentlyContinue
    exit 1
}
Write-Host "Installed $Full (LOCAL SERVICE, $sid)."
exit 0
