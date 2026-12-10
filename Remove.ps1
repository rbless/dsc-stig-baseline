#Requires -RunAsAdministrator
<#
.SYNOPSIS
    cleans prior dsc baseline state from a target node before applying a new one.

.DESCRIPTION
    clears the lcm mof stages (current, pending, previous), unregisters any
    lingering dsc scheduled tasks, and archives the previous C:\DSC extraction
    folder so the new zip can extract cleanly.

    run this before dropping a new DSC-vX.Y.Z zip on a server that already has an
    earlier baseline applied. the goal is to stop the lcm from fighting a stale
    mof and to prevent the nested-extraction landmine where a new zip extracts
    into C:\DSC\DSC\ on top of the old one.

    enforced os state (reg keys, services, firewall, audit policy) is NOT rolled
    back. dsc is declarative -- the new baseline reconverges on the next Apply.

.PARAMETER dscroot
    path of the previous extraction to archive. defaults to C:\DSC. if the script
    is running from inside this path, the archive step is skipped and the exact
    command to run afterward is printed to the log.

.PARAMETER keep
    if $true, rename the old folder to C:\DSC.old-<timestamp> (safer -- preserves
    prior Logs\ output for forensics). if $false, delete outright. default: $true.

.EXAMPLE
    .\Remove.ps1
    .\Remove.ps1 -Keep $false
    .\Remove.ps1 -DscRoot C:\DSC
#>

[CmdletBinding()]
param (
    [string]$dscroot = 'C:\DSC',
    [bool]  $keep    = $true
)

Set-StrictMode -Version Latest
$erroractionpreference = 'Stop'

# ---------------------------------------------------------------------------
# logging -- always write to C:\Windows\Temp so the log survives the rename
# ---------------------------------------------------------------------------
$logdir  = 'C:\Windows\Temp'
$logfile = Join-Path $logdir "DSC-Remove_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"

# write-log: timestamped entry to $logfile and routed to host/warning/error by level
function Write-Log {
    param(
        [string]$message,
        [ValidateSet('info','warn','error')]
        [string]$level = 'info'
    )
    $entry = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [$level] $message"
    Add-Content -Path $logfile -Value $entry
    switch ($level) {
        'warn'  { Write-Warning $entry }
        'error' { Write-Error   $entry }
        default { Write-Host    $entry }
    }
}

# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
try {
    Write-Log "========== remove started on $env:COMPUTERNAME =========="
    Write-Log "dscroot: $dscroot  keep: $keep"

    # safety guard -- refuse to operate on a drive root or suspiciously short path.
    # a mis-passed -DscRoot C:\ would otherwise archive or delete the entire drive.
    if ($dscroot -match '^[A-Za-z]:\\?$' -or (Split-Path $dscroot -Leaf).Length -lt 2) {
        throw "refusing to operate on suspiciously short dscroot: '$dscroot'. pass an explicit path like C:\DSC."
    }

    # ---- step 1: clear lcm mof stages
    # Remove-DscConfigurationDocument on Pending and Current also cancels any in-flight
    # consistency pass, so there is no separate stop step. there is no supported
    # Stop-DscConfiguration cmdlet -- if a configuration is truly hung, reboot and rerun.
    Write-Log "--- step 1: clearing lcm mof stages ---"
    foreach ($stage in 'Current','Pending','Previous') {
        try {
            Remove-DscConfigurationDocument -Stage $stage -Force -ErrorAction Stop
            Write-Log "removed stage: $stage"
        } catch {
            Write-Log "stage ${stage}: nothing to remove or not present"
        }
    }

    # ---- step 2: unregister lingering dsc scheduled tasks
    # bootstrap step 5 registers DSC-ApplyOnBoot at the root for startup reapply. older forks
    # and hand-rolled remediation scripts sometimes leave vendor-named tasks behind too.
    # sweep covers:
    #   - everything under \Microsoft\Windows\Desired State Configuration\ (Consistency,
    #     DSCRestartBootTask -- microsoft-owned, should not persist across a clean install)
    #   - any root-level task starting with DSC- (DSC-ApplyOnBoot, DSC-STIG_*, etc.)
    #   - any root-level task starting with PowerSTIG_
    Write-Log "--- step 2: scanning for lingering dsc scheduled tasks ---"
    $tasks = @()
    $tasks += Get-ScheduledTask -TaskPath '\Microsoft\Windows\Desired State Configuration\*' -ErrorAction SilentlyContinue
    $tasks += Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -match '^(PowerSTIG_|DSC-)' }
    if ($tasks) {
        foreach ($t in $tasks) {
            try {
                Unregister-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -Confirm:$false -ErrorAction Stop
                Write-Log "unregistered: $($t.TaskPath)$($t.TaskName)"
            } catch {
                Write-Log "unregister failed for $($t.TaskName): $($_ -replace '[\r\n]+',' ')" 'warn'
            }
        }
    } else {
        Write-Log "no dsc scheduled tasks found"
    }

    # ---- step 3: archive the prior extraction folder
    # if the script is running from INSIDE $dscroot powershell holds the working directory
    # and Rename-Item will fail. detect that case, skip the archive, and print the exact
    # command for the user to run after exiting the folder.
    Write-Log "--- step 3: archiving prior extraction at $dscroot ---"
    if (-not (Test-Path $dscroot)) {
        Write-Log "$dscroot does not exist -- nothing to archive"
    } else {
        $resolvedRoot   = (Resolve-Path $dscroot).Path.TrimEnd('\')
        $resolvedScript = if ($PSScriptRoot) { (Resolve-Path $PSScriptRoot).Path.TrimEnd('\') } else { '' }
        $insideRoot     = $resolvedScript -and ($resolvedScript -eq $resolvedRoot -or $resolvedScript.StartsWith($resolvedRoot + '\'))

        if ($insideRoot) {
            Write-Log "running from inside $dscroot -- cannot archive from here" 'warn'
            if ($keep) {
                $target = "$dscroot.old-$(Get-Date -Format 'yyyyMMdd_HHmmss')"
                Write-Log "after this session exits, run: Rename-Item '$dscroot' '$(Split-Path $target -Leaf)'" 'warn'
            } else {
                Write-Log "after this session exits, run: Remove-Item '$dscroot' -Recurse -Force" 'warn'
            }
        } elseif ($keep) {
            $target = "$dscroot.old-$(Get-Date -Format 'yyyyMMdd_HHmmss')"
            Rename-Item -Path $dscroot -NewName (Split-Path $target -Leaf) -ErrorAction Stop
            Write-Log "archived to: $target"
        } else {
            Remove-Item -Path $dscroot -Recurse -Force -ErrorAction Stop
            Write-Log "deleted: $dscroot"
        }
    }

    Write-Log "========== remove complete -- lcm is clean, safe to drop new zip =========="
    Write-Log "log: $logfile"
}
catch {
    Write-Log "fatal error: $($_ -replace '[\r\n]+',' ')" 'error'
    Write-Log "stack trace: $($_.ScriptStackTrace -replace '[\r\n]+',' | ')" 'error'
    exit 1
}
