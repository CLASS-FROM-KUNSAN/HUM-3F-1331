# Check, lock down, reinstall or unlock the UNPRIVILEGED web half of the admin server
# (docs/ADMIN_COMPROMISE.md, section 3). Companion of admin_web_task.ps1.
#
#   -Check      no admin needed. Exit 0 only when ALL of these hold:
#               1. installed web.py == repo web.py (sha256)
#               2. LOCAL SERVICE and the AdminWeb task SID cannot write the install folder
#               3. task AdminWeb: LOCAL SERVICE, one privilege, our python.exe + web.py
#               4. firewall: inbound allow only from 100.64.0.0/10, outbound block
#               5. the repo folder (and -Deny folders) still deny the task SID
#   -Lockdown   admin. lockdown.json for the admin server core, task disabled and stopped,
#               inbound firewall rule set to Block, link\web.json (channel key) deleted
#   -Reinstall  admin. remove + install again (admin_web_task.ps1): new Python, new task, new task SID.
#               Clears the "reinstall" flag and the recorded web.py hash. Stays locked: run admin_unlock.bat next.
#   -Unlock     admin. Only if -Check passes: task enabled, firewall back to Allow. It does NOT release the
#               lockdown: the core keeps refusing everything until scripts\admin_unlock.bat (which calls
#               this) has matched student id, password, GitHub token and authenticator code.
#
# Usage (from the account that runs the admin server; admin actions self-elevate):
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\admin_web_guard.ps1 -Check
#   ... -Lockdown | -Reinstall | -Unlock      [-Data "D:\sync-note-data"]  [-Deny "folder|folder"]

param([switch]$Check, [switch]$Lockdown, [switch]$Reinstall, [switch]$Unlock,
      [string]$Data = "", [string]$Deny = "", [string]$Owner = "", [switch]$NoElevate)

$ErrorActionPreference = "Stop"
$Repo = Split-Path -Parent $PSScriptRoot
$Root = Join-Path $env:ProgramFiles "sync-note-web"
$Link = Join-Path $Root "link"
$Py = Join-Path $Root ".python\python\python.exe"
$Full = "\Sync Note\AdminWeb"
$RuleIn = "SyncNote-AdminWeb-In"
$RuleOut = "SyncNote-AdminWeb-Out"
$LocalService = "S-1-5-19"
# The data folder belongs to the user who runs the admin server: resolve it BEFORE UAC may switch account.
if (-not $Data) { $Data = Join-Path $env:LOCALAPPDATA "sync-note" }
if (-not $Owner) { $Owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
$Control = Join-Path $Data "state\admin_server\control"
$Record = Join-Path $Data "state\admin_server\web.sha256"

if (@($Check, $Lockdown, $Reinstall, $Unlock | Where-Object { $_ }).Count -ne 1) {
    Write-Host "Pick exactly one of -Check, -Lockdown, -Reinstall, -Unlock."; exit 2
}

function Write-Json([string]$Path, [string]$Text) {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Path) | Out-Null
    [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding $false))
}

function Get-SidOf($ref) {
    try { return $ref.Translate([Security.Principal.SecurityIdentifier]).Value } catch { return "" }
}

function Get-TaskSid {
    $text = (& schtasks.exe /showsid /tn $Full 2>$null | Out-String)
    if ($text -match 'S-1-5-87(-\d+)+') { return $Matches[0] }
    return ""
}

function Test-Install {
    $bad = @()
    # -Lockdown turns the inbound rule to Block on purpose: that is not tampering.
    $okIn = if (Test-Path -LiteralPath (Join-Path $Control "lockdown.json")) { @("Allow", "Block") } else { @("Allow") }
    $inst = Join-Path $Root "web.py"
    $src = Join-Path $Repo "src\syncnote\admin_server\web.py"
    if (-not (Test-Path -LiteralPath $inst)) { return @("web half is not installed ($inst)") }
    if ((Get-FileHash -LiteralPath $inst).Hash -ne (Get-FileHash -LiteralPath $src).Hash) {
        $bad += "installed web.py differs from the repo (tampered or outdated: run -Reinstall)"
    }
    $sid = Get-TaskSid
    if (-not $sid) { $bad += "task $Full not found" }
    $writeRights = [Security.AccessControl.FileSystemRights]"Write, Modify, FullControl, CreateFiles, AppendData, Delete, ChangePermissions, TakeOwnership"
    foreach ($p in @($Root, (Join-Path $Root ".python"), $inst)) {
        if (-not (Test-Path -LiteralPath $p)) { continue }
        foreach ($ace in (Get-Acl -LiteralPath $p).Access) {
            $who = Get-SidOf $ace.IdentityReference
            if ($ace.AccessControlType -eq "Allow" -and ($who -eq $LocalService -or ($sid -and $who -eq $sid)) -and
                ($ace.FileSystemRights -band $writeRights)) {
                $bad += "$who can write $p ($($ace.FileSystemRights))"
            }
        }
    }
    try {
        [xml]$x = (& schtasks.exe /query /tn $Full /xml 2>$null | Out-String)
        $pr = $x.Task.Principals.Principal
        $ex = $x.Task.Actions.Exec
        if ($pr.UserId -ne $LocalService) { $bad += "task runs as $($pr.UserId), not LOCAL SERVICE" }
        $privs = @($pr.RequiredPrivileges.Privilege)
        if ($privs.Count -ne 1 -or $privs[0] -ne "SeChangeNotifyPrivilege") { $bad += "task privileges changed: $($privs -join ',')" }
        if ($ex.Command -ne $Py) { $bad += "task command changed: $($ex.Command)" }
        if ($ex.Arguments -notlike "*$Root\web.py*") { $bad += "task arguments changed: $($ex.Arguments)" }
    } catch { $bad += "cannot read task $Full" }
    $in = Get-NetFirewallRule -Name $RuleIn -ErrorAction SilentlyContinue
    $out = Get-NetFirewallRule -Name $RuleOut -ErrorAction SilentlyContinue
    if (-not $in -or "$($in.Action)" -notin $okIn -or "$($in.Enabled)" -ne "True") { $bad += "inbound rule $RuleIn missing, disabled or not Allow" }
    elseif (@(($in | Get-NetFirewallAddressFilter).RemoteAddress) -join "," -ne "100.64.0.0/10") { $bad += "inbound rule allows more than the tailnet" }
    if (-not $out -or "$($out.Action)" -ne "Block" -or "$($out.Enabled)" -ne "True") { $bad += "outbound rule $RuleOut missing, disabled or not Block" }
    if ($sid) {
        foreach ($d in @(@($Repo) + @($Deny -split '\|') | Where-Object { $_ })) {
            $hit = (Get-Acl -LiteralPath $d).Access | Where-Object {
                $_.AccessControlType -eq "Deny" -and (Get-SidOf $_.IdentityReference) -eq $sid }
            if (-not $hit) { $bad += "folder no longer denies the task: $d" }
        }
    }
    return $bad
}

if ($Check) {
    $bad = @(Test-Install)
    if ($bad.Count -eq 0) { Write-Host "OK: web half matches what was installed."; exit 0 }
    $bad | ForEach-Object { Write-Host "FAIL: $_" }
    exit 1
}

# --- the rest needs admin rights ---------------------------------------------------------
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    if ($NoElevate) { Write-Host "Administrator rights are needed."; exit 1 }
    $argv = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"", "-NoElevate", "-Data", "`"$Data`"", "-Owner", $Owner)
    if ($Lockdown) { $argv += "-Lockdown" }
    if ($Reinstall) { $argv += "-Reinstall" }
    if ($Unlock) { $argv += "-Unlock" }
    if ($Deny) { $argv += @("-Deny", "`"$Deny`"") }
    try { $p = Start-Process powershell.exe -Verb RunAs -ArgumentList $argv -Wait -PassThru }
    catch { Write-Host "UAC was declined: $($_.Exception.Message)"; exit 1 }
    exit $p.ExitCode
}

if ($Lockdown) {
    Write-Json (Join-Path $Control "lockdown.json") ('{"reason": "guard_lockdown", "by": "guard", "at": ' + [int][double]::Parse((Get-Date -UFormat %s)) + '}')
    try { Disable-ScheduledTask -TaskPath "\Sync Note\" -TaskName "AdminWeb" | Out-Null } catch {}
    try { Stop-ScheduledTask -TaskPath "\Sync Note\" -TaskName "AdminWeb" } catch {}
    Get-Process -Name python -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Py } | Stop-Process -Force
    try { Set-NetFirewallRule -Name $RuleIn -Action Block } catch {}
    Remove-Item -LiteralPath (Join-Path $Link "web.json") -Force -ErrorAction SilentlyContinue
    Write-Host "Locked down. Check with -Check, fix, then -Reinstall and scripts\admin_unlock.bat."
    exit 0
}

if ($Reinstall) {
    $task = Join-Path $PSScriptRoot "admin_web_task.ps1"
    $denyArg = @(); if ($Deny) { $denyArg = @("-Deny", $Deny) }
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $task -Remove -NoElevate -Owner $Owner @denyArg
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $task -NoElevate -Owner $Owner @denyArg
    if ($LASTEXITCODE -ne 0) { Write-Host "Reinstall failed ($LASTEXITCODE)."; exit 1 }
    # Stay locked: the new task starts but the core keeps the channel closed until admin_unlock.bat.
    try { Disable-ScheduledTask -TaskPath "\Sync Note\" -TaskName "AdminWeb" | Out-Null } catch {}
    Remove-Item -LiteralPath (Join-Path $Control "reinstall") -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $Record -Force -ErrorAction SilentlyContinue
    Write-Host "Reinstalled. Run scripts\admin_unlock.bat to open it again."
    exit 0
}

if ($Unlock) {
    if (Test-Path -LiteralPath (Join-Path $Control "reinstall")) { Write-Host "A reinstall was requested: run -Reinstall first."; exit 1 }
    $bad = @(Test-Install)
    if ($bad.Count -ne 0) { $bad | ForEach-Object { Write-Host "FAIL: $_" }; Write-Host "Not unlocked."; exit 1 }
    try { Enable-ScheduledTask -TaskPath "\Sync Note\" -TaskName "AdminWeb" | Out-Null } catch {}
    try { Set-NetFirewallRule -Name $RuleIn -Action Allow } catch {}
    try { Start-ScheduledTask -TaskPath "\Sync Note\" -TaskName "AdminWeb" } catch {}
    Write-Host "Web half is ready. The lockdown itself is released only by scripts\admin_unlock.bat."
    exit 0
}
