#Requires -Version 5.1
<#
.SYNOPSIS
    assembles the dsc package and produces a versioned zip ready for blob storage.

.DESCRIPTION
    run this on your dev machine or in your azure devops pipeline (build agent).
    do not run on the target vms.

    what it does:
      1. reads version from version file
      2. validates that vendored modules exist
      3. assembles the full C:\DSC folder structure into a staging directory
      4. stamps build date and builder name into version
      5. outputs dsc-stig-fixed.zip for blob storage pipeline (previous zip renamed with datestamp)

.PARAMETER sourceroot
    root of this repo / working directory. default: script directory.

.PARAMETER modulespath
    where VendorModules.ps1 dropped the downloaded modules.
    default: C:\DSC\VendorOutput\Modules

.PARAMETER outputpath
    where the final zip is written. default: <sourceroot>\dist

.PARAMETER packageversion
    override the version in the version file. optional.

.PARAMETER builtby
    name/identity stamped into version. defaults to current user.

.EXAMPLE
    .\Build-Package.ps1
    .\Build-Package.ps1 -PackageVersion '1.2.0' -BuiltBy 'pipeline-agent'
#>

[CmdletBinding()]
param (
    [string]$sourceroot     = $PSScriptRoot,
    [string]$modulespath    = (Join-Path $PSScriptRoot 'VendorOutput\Modules'),
    [string]$outputpath     = (Join-Path $PSScriptRoot 'dist'),
    [string]$packageversion = '',
    [string]$builtby        = $env:USERNAME
)

Set-StrictMode -Version Latest
$erroractionpreference = 'Stop'

# ---------------------------------------------------------------------------
# logging
# ---------------------------------------------------------------------------
$logdir  = Join-Path $sourceroot 'Logs'
$null    = New-Item -ItemType Directory -Path $logdir -Force
$logfile = Join-Path $logdir "Build_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"

##### write-log: accepts a message string and optional level (info/warn/error). builds a timestamped entry string and appends it to the build log file only — no console output, console is handled by write-step/ok/fail #####
function Write-Log {
    param(
        [string]$message,
        [ValidateSet('info','warn','error')]
        [string]$level = 'info'
    )
    $entry = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [$level] $message"
    Add-Content -Path $logfile -Value $entry
}

##### write-step: prints a cyan section header to console and mirrors it to the log file — used to mark the start of each numbered build step #####
function Write-Step {
    param([string]$msg)
    Write-Host "`n==> $msg" -ForegroundColor Cyan
    Write-Log $msg
}

##### write-ok: prints a green success line to console and mirrors it to the log file — used to confirm each item within a step completed successfully #####
function Write-OK {
    param([string]$msg)
    Write-Host "    [OK] $msg" -ForegroundColor Green
    Write-Log "[ok] $msg"
}

##### write-fail: logs the message at error level then calls write-error to throw — terminates the build with a clear failure message #####
function Write-Fail {
    param([string]$msg)
    Write-Log $msg 'error'
    Write-Error "    [FAIL] $msg"
}

try {

# ---------------------------------------------------------------------------
# step 1: load and validate version
# ---------------------------------------------------------------------------
Write-Step "loading version metadata"

$versionfile = Join-Path $sourceroot 'VERSION'

##### check the version file exists before trying to parse it — if missing the repo is incomplete, fail the build immediately #####
if (-not (Test-Path $versionfile)) { Write-Fail "version file not found at $versionfile" }

$versiondata = Get-Content $versionfile -Raw | ConvertFrom-Json

##### check if a packageversion override was passed in — if so, replace the version read from file before stamping and naming the zip #####
if ($packageversion) {
    $versiondata.PackageVersion = $packageversion
}

$version   = $versiondata.PackageVersion
$builddate = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')

##### stamp the build metadata into the version object — these values get written into the package so the deployed zip is self-describing #####
$versiondata.BuildDate = $builddate
$versiondata.BuiltBy   = $builtby

Write-OK "package version : $version"
Write-OK "stig version    : $($versiondata.StigVersion)"
Write-OK "built by        : $builtby"
Write-OK "build date      : $builddate"

# ---------------------------------------------------------------------------
# step 2: validate vendored modules exist
# ---------------------------------------------------------------------------
Write-Step "validating vendored modules at: $modulespath"

##### these modules must be pre-downloaded by VendorModules.ps1 on an internet-connected machine — target vms have no internet access so they must be in the package #####
$requiredmodules = @(
    'PowerSTIG'
    'PSDscResources'
    'SecurityPolicyDsc'
    'AuditPolicyDsc'
    'AccessControlDsc'
    'FileContentDsc'
    'xDnsServer'
    'xWebAdministration'
)

$missingmodules = @()

##### iterate each required module name — checks if a matching directory exists under modulespath, accumulates any missing ones into missingmodules for a single combined failure message #####
foreach ($mod in $requiredmodules) {
    $modpath = Join-Path $modulespath $mod
    if (Test-Path $modpath) {
        Write-OK $mod
    } else {
        $missingmodules += $mod
        Write-Host "    [MISS] $mod" -ForegroundColor Yellow
    }
}

##### check if any modules were missing — fail the entire build with the full list rather than partially packaging an incomplete set #####
if ($missingmodules.Count -gt 0) {
    Write-Fail @"
missing modules: $($missingmodules -join ', ')
run VendorModules.ps1 on an internet-connected machine first:
    .\VendorModules.ps1 -OutputPath '$modulespath'
"@
}

# ---------------------------------------------------------------------------
# step 3: create staging directory
# ---------------------------------------------------------------------------
Write-Step "creating staging directory"

##### use a unique temp path derived from the current timestamp so parallel builds running simultaneously do not collide on the same staging folder #####
$stagingroot = Join-Path $env:TEMP "DSC_staging_$(Get-Date -Format 'yyyyMMddHHmmss')"
$dscstage    = Join-Path $stagingroot 'DSC'

##### iterate the full target folder list — creates each subdirectory in staging to mirror the exact structure that will exist on the vm after zip extraction #####
$folders = @(
    ''                    # dsc root
    'Configurations'      # ps1 config scripts
    'Modules'             # vendored psmodules
    'Downloads'           # runtime staging (empty in zip, used by scripts at runtime)
    'Logs'                # runtime logs (empty in zip)
    'MOF'                 # compiled at bootstrap (empty in zip)
    'LCM'                 # lcm meta-mof (empty in zip)
    'Reports'             # drift json reports
    'History'             # previous installs archived by bootstrap
)

foreach ($folder in $folders) {
    $path = if ($folder) { Join-Path $dscstage $folder } else { $dscstage }
    $null = New-Item -ItemType Directory -Path $path -Force
    Write-OK "created: DSC\$folder"
}

##### iterate the runtime-only folders and drop a .gitkeep placeholder in each — ensures zip extraction recreates the empty folders on the target vm #####
foreach ($runtimefolder in @('Downloads', 'Logs', 'MOF', 'LCM', 'Reports', 'History')) {
    $placeholder = Join-Path $dscstage "$runtimefolder\.gitkeep"
    '' | Out-File -FilePath $placeholder -Encoding ASCII
}

# ---------------------------------------------------------------------------
# step 4: copy scripts and configs
# ---------------------------------------------------------------------------
Write-Step "copying scripts and configuration files"

##### define source-to-destination mapping for each deployable root-level script #####
$filestocopy = @(
    @{ src = 'Bootstrap.ps1';  dst = '' }
    @{ src = 'Apply.ps1';      dst = '' }
    @{ src = 'DriftTest.ps1';  dst = '' }
    @{ src = 'readme.txt';     dst = '' }
)

##### iterate the file map — resolves full source and destination paths, checks the source exists, then copies into staging #####
foreach ($file in $filestocopy) {
    $srcpath = Join-Path $sourceroot $file.src
    $dstdir  = if ($file.dst) { Join-Path $dscstage $file.dst } else { $dscstage }
    if (-not (Test-Path $srcpath)) { Write-Fail "source file not found: $srcpath" }
    Copy-Item -Path $srcpath -Destination $dstdir -Force
    Write-OK $file.src
}

##### copy all configuration scripts as a group rather than listing individually — ensures new configs are picked up automatically #####
$configsrc = Join-Path $sourceroot 'Configurations'
$configdst = Join-Path $dscstage 'Configurations'
Get-ChildItem -Path $configsrc -Filter '*.ps1' | ForEach-Object {
    Copy-Item -Path $_.FullName -Destination $configdst -Force
    Write-OK "Configurations\$($_.Name)"
}

# ---------------------------------------------------------------------------
# step 5: write stamped version into package
# ---------------------------------------------------------------------------
Write-Step "writing stamped version into package"

##### overwrite the version file in staging with the build-stamped copy — the deployed package version file will reflect actual build time and builder identity #####
$stampedversionpath = Join-Path $dscstage 'VERSION'
$versiondata | ConvertTo-Json -Depth 5 | Out-File -FilePath $stampedversionpath -Encoding UTF8
Write-OK "version stamped"

# ---------------------------------------------------------------------------
# step 6: copy vendored modules
# ---------------------------------------------------------------------------
Write-Step "copying vendored modules"

$moduledest = Join-Path $dscstage 'Modules'

##### iterate each module directory under modulespath and copy the entire folder tree into the staging modules directory wholesale — VMware.* excluded as they are unrelated to windows stig #####
Get-ChildItem -Path $modulespath -Directory | Where-Object { $_.Name -notlike 'VMware*' } | ForEach-Object {
    Copy-Item -Path $_.FullName -Destination (Join-Path $moduledest $_.Name) -Recurse -Force
    Write-OK $_.Name
}

# ---------------------------------------------------------------------------
# step 7: copy scap scanner and stig benchmark content
# ---------------------------------------------------------------------------
Write-Step "copying SCAP scanner and STIG benchmark content"

##### SCAP\ holds the self-contained SCC installer plus docs — target vms have no internet so the scanner must ship in-package. the inner scc-5.12_Windows.zip is dropped from staging since SCC_5.12_Windows_Setup.exe already is the installer and the inner zip duplicates the payload #####
$scapsrc = Join-Path $sourceroot 'SCAP'
if (-not (Test-Path $scapsrc)) { Write-Fail "SCAP folder not found at $scapsrc" }
Copy-Item -Path $scapsrc -Destination $dscstage -Recurse -Force
$redundantscczip = Join-Path $dscstage 'SCAP\scc-5.12_Windows\scc-5.12_Windows.zip'
if (Test-Path $redundantscczip) {
    Remove-Item $redundantscczip -Force
    Write-OK "SCAP\ (dropped redundant scc-5.12_Windows.zip)"
} else {
    Write-OK "SCAP\"
}

##### StigContent\ holds the disa scap benchmark zips that scc scans against — whole tree copied so whatever product set the operator curated in the repo ships as-is #####
$stigcontentsrc = Join-Path $sourceroot 'StigContent'
if (-not (Test-Path $stigcontentsrc)) { Write-Fail "StigContent folder not found at $stigcontentsrc" }
Copy-Item -Path $stigcontentsrc -Destination $dscstage -Recurse -Force
Write-OK "StigContent\"

# ---------------------------------------------------------------------------
# step 7a: copy dod certificate bundles
# ---------------------------------------------------------------------------
Write-Step "copying DoD certificate bundles"

##### Certs\ holds the disa pki .p7b bundles that bootstrap step 1b imports into
##### the target's local cert stores. target vms have no internet so these must ship
##### in-package. fail the build if the folder is empty rather than ship a non-functional
##### phase 6 zip -- scap would keep flagging the dod cert rules and operator would not
##### notice until a scan. #####
$certssrc = Join-Path $sourceroot 'Certs'
if (-not (Test-Path $certssrc)) { Write-Fail "Certs folder not found at $certssrc" }

$p7bfiles = @(Get-ChildItem -Path $certssrc -Filter '*.p7b' -File -ErrorAction SilentlyContinue)
if ($p7bfiles.Count -eq 0) {
    Write-Fail "no .p7b files found in $certssrc -- drop the DISA PKE bundles in before building"
}

Copy-Item -Path $certssrc -Destination $dscstage -Recurse -Force
foreach ($p7b in $p7bfiles) { Write-OK "Certs\$($p7b.Name)" }

# ---------------------------------------------------------------------------
# step 8: build zip
# ---------------------------------------------------------------------------
Write-Step "building zip"

$null = New-Item -ItemType Directory -Path $outputpath -Force

$zipname = "dsc-stig-fixed.zip"
$zippath = Join-Path $outputpath $zipname

##### rename any existing dsc-stig-fixed.zip with a datestamp before overwriting — the dated file indicates when that version was deprecated #####
if (Test-Path $zippath) {
    $deprecated = Join-Path $outputpath "dsc-stig-baseline-$(Get-Date -Format 'ddMMMyyyy_HHmm').zip"
    Rename-Item $zippath $deprecated -Force
    Write-Host "    archived previous zip as: $(Split-Path $deprecated -Leaf)"
}

##### use .net ZipFile directly rather than Compress-Archive — avoids the 2gb size limit that Compress-Archive hits with large module sets #####
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $dscstage,      # zip from the DSC dir itself so archive contents sit at the archive root (no DSC\ wrapper). consumers must extract INTO C:\DSC\ -- azure automation does this already; manual users see updated readme step 3.
    $zippath,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $false          # do not include the staging root directory name itself in the zip
)

Write-OK "zip created: $zippath"

##### remove the temp staging tree now that the zip is sealed — keeps the temp directory clean between builds #####
Remove-Item -Path $stagingroot -Recurse -Force

# ---------------------------------------------------------------------------
# summary
# ---------------------------------------------------------------------------
$zipsize = [math]::Round((Get-Item $zippath).Length / 1MB, 2)
Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "  package ready" -ForegroundColor Cyan
Write-Host "  file    : $zippath" -ForegroundColor White
Write-Host "  version : $version" -ForegroundColor White
Write-Host "  size    : $zipsize mb" -ForegroundColor White
Write-Host "  next    : upload to azure blob storage" -ForegroundColor White
Write-Host "========================================`n" -ForegroundColor Cyan
Write-Log "========== build complete - $zipname ($zipsize mb) =========="

}
catch {
    Write-Log "fatal error: $_" 'error'
    Write-Log "stack trace: $($_.ScriptStackTrace)" 'error'
    Write-Error "build failed: $_"
    exit 1
}
