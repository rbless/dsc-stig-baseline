#Requires -RunAsAdministrator
<#
.SYNOPSIS
    bootstraps the dsc environment on a freshly provisioned vm.

.DESCRIPTION
    performs four steps in sequence:
      1. installs vendored powershell modules from C:\DSC\Modules (no internet required)
      2. configures the local configuration manager (lcm)
      3. detects installed products (os version, sql server, oracle) and compiles
         one mof per detected target into C:\DSC\MOF\<target>\
      4. archives any previous install before overwriting

    run this script first after the zip is extracted.
    then run Apply.ps1 to enforce the configuration.

    add new stig targets by dropping a config script into Configurations\
    and adding an entry to the $configmap table in this script.

.PARAMETER dscroot
    root path where the dsc zip was extracted. defaults to $PSScriptRoot so
    the script works from wherever it lives on disk -- typically C:\DSC but
    not required to be. automation can still pass an explicit path if needed.

.PARAMETER aggressivepua
    forwarded to DefenderAVSTIG. $true flips v-213426 (pua block) from
    AuditMode to Enabled. default $false -- pua stays in audit until dev
    confirms no admin tool is misclassified.

.PARAMETER asrmode
    forwarded to DefenderAVSTIG. 'Audit' (default) runs all tier 4 asr /
    network-protection rules in audit-only mode. 'Enforce' puts them in
    block mode. flip only after a clean dev-env audit log.

.EXAMPLE
    .\Bootstrap.ps1

.EXAMPLE
    .\Bootstrap.ps1 -AsrMode Enforce -AggressivePua $true

.NOTES
    some domain-specific STIGs (e.g. user rights assignments that check domain SIDs) cannot apply
    to a machine that is not domain-joined. it is normal for these to fail or error during testing
    on a standalone VM — they are not bugs, just controls that require a domain context to evaluate.
#>

[CmdletBinding()]
param (
    [string]$dscroot = $PSScriptRoot,

    [bool]$aggressivepua = $false,

    [ValidateSet('Audit', 'Enforce')]
    [string]$asrmode = 'Audit'
)

Set-StrictMode -Version Latest
$erroractionpreference = 'Stop'

# ---------------------------------------------------------------------------
# logging
# ---------------------------------------------------------------------------
$logdir  = Join-Path $dscroot 'Logs'
$null    = New-Item -ItemType Directory -Path $logdir -Force
$logfile = Join-Path $logdir "Bootstrap_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"

# write-log: accepts a message string and optional level (info/warn/error). builds a timestamped entry string, appends it to the log file, then routes output to write-warning, write-error, or write-host depending on level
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
# target detection
# ---------------------------------------------------------------------------
# get-stigtargets: inspects the local machine and returns a list of target keys
# representing what stig configs should be compiled. checks os version, sql server
# registry keys, and oracle registry keys. only returns targets that have a known
# mapping in the configmap -- unknown products are logged as warnings and skipped
function Get-StigTargets {
    $detected = [System.Collections.Generic.List[string]]::new()

    # os version -- always present. use win32_operatingsystem caption to determine which
    # windows server stig applies. domainrole 4/5 = domain controller, 2/3 = member server
    $osinfo   = Get-WmiObject -Class Win32_OperatingSystem -ErrorAction SilentlyContinue
    $sysinfo  = Get-WmiObject -Class Win32_ComputerSystem  -ErrorAction SilentlyContinue
    # wmi can return $null if the repo is broken. under strictmode latest a property read on
    # $null throws an obscure 'property cannot be found' -- null-guard here so the actual
    # cause (wmi unavailable) surfaces as a clean warning instead.
    if (-not $osinfo) { throw "Win32_OperatingSystem query returned null -- wmi repo may be broken, cannot detect os" }
    $osrole = if ($sysinfo -and $sysinfo.DomainRole -ge 4) { 'dc' } else { 'ms' }

    # match caption against known windows server release strings -- update the list as new stig benchmarks become available
    switch -Wildcard ($osinfo.Caption) {
        '*2012*' { $detected.Add("WS2012R2:$osrole") }
        '*2016*' { $detected.Add("WS2016:$osrole")   }
        '*2019*' { $detected.Add("WS2019:$osrole")   }
        '*2022*' { $detected.Add("WS2022:$osrole")   }
        default  { Write-Log "unrecognized os: $($osinfo.Caption) -- no os stig will be applied" 'warn' }
    }

    # defender av ships on every supported windows server; whenever any ws target is detected, add DefenderAV so its mof compiles alongside the os.
    if ($detected | Where-Object { $_ -match '^WS' }) {
        $detected.Add('DefenderAV')
    }

    # .net framework 4.x ships with every supported windows server (bundled since 2012). same always-add pattern as DefenderAV so the stig compiles alongside the os.
    if ($detected | Where-Object { $_ -match '^WS' }) {
        $detected.Add('DotNetFramework40')
    }

    # edge ships with every supported windows server (WS2019/WS2022 bundled, WS2016 via normal updates).
    # same always-add pattern as DefenderAV / DotNetFramework40 so the stig compiles alongside the os.
    if ($detected | Where-Object { $_ -match '^WS' }) {
        $detected.Add('Edge')
    }

    # sql server -- enumerate Instance Names\SQL registry values, which list actual engine instances.
    # each value name is the instance name (MSSQLSERVER for default, or a named instance like SQLEXPRESS).
    # each value data is MSSQLXX.INSTANCENAME where XX encodes the sql major version
    # (11=2012, 12=2014, 13=2016, 14=2017, 15=2019). using Instance Names rather than numeric
    # subkeys avoids false positives from sql client tools that register subkeys without an engine.
    $sqlinstanceskey = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL'
    if (Test-Path $sqlinstanceskey) {
        # each value under Instance Names\SQL is one engine instance -- name is the instance name,
        # data encodes the sql version via the MSSQLXX prefix. encode both as SQL2017:INSTANCENAME
        # so the instance name survives into the mof compilation step
        $instanceprops = Get-ItemProperty $sqlinstanceskey -ErrorAction SilentlyContinue
        if ($instanceprops) {
            $instanceprops.PSObject.Properties |
                Where-Object { $_.Name -notlike 'PS*' } |
                ForEach-Object {
                    $instancename = $_.Name   # e.g. MSSQLSERVER or SQLEXPRESS
                    $regref       = $_.Value  # e.g. MSSQL14.MSSQLSERVER
                    if ($regref -match '^MSSQL(\d+)\.') {
                        switch ($matches[1]) {
                            '11' { $detected.Add("SQL2012:$instancename") }
                            '12' { $detected.Add("SQL2014:$instancename") }
                            '13' { $detected.Add("SQL2016:$instancename") }
                            '14' { $detected.Add("SQL2017:$instancename") }
                            '15' { $detected.Add("SQL2019:$instancename") }
                        }
                    }
                }
        }
    }

    # oracle -- check HKLM:\SOFTWARE\ORACLE for KEY_ prefixed subkeys representing oracle homes.
    # each home has an ORACLE_HOME_VERSION property -- match major version to stig target name
    $oraclekey = 'HKLM:\SOFTWARE\ORACLE'
    if (Test-Path $oraclekey) {
        # iterate KEY_ subkeys -- each one is an oracle home. extract major version from ORACLE_HOME_VERSION property
        Get-ChildItem $oraclekey -ErrorAction SilentlyContinue |
            Where-Object { $_.PSChildName -match '^KEY_' } |
            ForEach-Object {
                $props = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
                # try ORACLE_HOME_VERSION first; fall back to parsing the major version from the key name (e.g. KEY_OraDB19Home1 -> 19)
                $ver = $null
                if ($props -and $props.PSObject.Properties['ORACLE_HOME_VERSION']) {
                    $ver = $props.ORACLE_HOME_VERSION
                } elseif ($_.PSChildName -match 'Ora\w*?(\d{2})') {
                    $ver = $matches[1]
                }
                # add oracle target only once per major version even if multiple homes exist
                if ($ver -match '^12' -and 'Oracle12c' -notin $detected) { $detected.Add('Oracle12c') }
                if ($ver -match '^19' -and 'Oracle19c' -notin $detected) { $detected.Add('Oracle19c') }
            }
    }

    # iis -- check for the W3SVC service which is present whenever the web server role is installed
    $iissvc = Get-Service -Name 'W3SVC' -ErrorAction SilentlyContinue
    if ($iissvc) {
        # iis version is tied to the os -- derive from os caption rather than a separate iis version check
        switch -Wildcard ($osinfo.Caption) {
            '*2012*' { $detected.Add('IIS8.5') }
            '*2016*' { $detected.Add('IIS10.0') }
            '*2019*' { $detected.Add('IIS10.0') }
            '*2022*' { $detected.Add('IIS10.0') }
        }
    }

    # apache -- check for apache service or registry entry. apache on windows typically
    # registers a service named Apache* and may have a registry key under apache software foundation
    $apachesvc = Get-Service -Name 'Apache*' -ErrorAction SilentlyContinue | Select-Object -First 1
    $apachekey = 'HKLM:\SOFTWARE\Apache Software Foundation'
    if ($apachesvc -or (Test-Path $apachekey)) {
        # apache httpd 2.4 is the current stig-covered version -- add detection for other versions if needed
        $detected.Add('Apache2.4')
    }

    # adobe acrobat / reader -- check both 32-bit and 64-bit registry hives.
    # acrobat pro registers under Adobe Acrobat, reader under Acrobat Reader
    $adobepaths = @(
        'HKLM:\SOFTWARE\Adobe\Acrobat Reader'
        'HKLM:\SOFTWARE\Adobe\Adobe Acrobat'
        'HKLM:\SOFTWARE\WOW6432Node\Adobe\Acrobat Reader'
        'HKLM:\SOFTWARE\WOW6432Node\Adobe\Adobe Acrobat'
    )
    # check each adobe registry path -- add target once on first match regardless of how many adobe products are found
    $adobefound = $adobepaths | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($adobefound) {
        $detected.Add('AdobeAcrobat')
    }

    return $detected
}

# ---------------------------------------------------------------------------
# config map -- add new stig targets here
# ---------------------------------------------------------------------------
# configmap: maps each target key returned by get-stigtargets to the config script and
# dsc configuration function name. os targets include a :role suffix (e.g. WS2016:ms)
# which is stripped when looking up the entry -- the osrole is passed as a parameter instead
$configmap = [ordered]@{
    'WS2016'    = @{ Script = 'Configurations\WindowsServer2016STIG.ps1';   Function = 'windowsserver2016stig'   }
    'WS2019'    = @{ Script = 'Configurations\WindowsServer2019STIG.ps1';   Function = 'windowsserver2019stig'   }
    'WS2022'    = @{ Script = 'Configurations\WindowsServer2022STIG.ps1';   Function = 'windowsserver2022stig'   }
    'SQL2012'   = @{ Script = 'Configurations\SqlServer2012STIG.ps1';       Function = 'sqlserver2012stig'       }
    'SQL2014'   = @{ Script = 'Configurations\SqlServer2014STIG.ps1';       Function = 'sqlserver2014stig'       }
    'SQL2016'   = @{ Script = 'Configurations\SqlServer2016STIG.ps1';       Function = 'sqlserver2016stig'       }
    'SQL2017'   = @{ Script = 'Configurations\SqlServer2017STIG.ps1';       Function = 'sqlserver2017stig'       }
    'SQL2019'   = @{ Script = 'Configurations\SqlServer2019STIG.ps1';       Function = 'sqlserver2019stig'       }
    'IIS8.5'       = @{ Script = 'Configurations\IIS85STIG.ps1';              Function = 'iis85stig'              }
    'IIS10.0'      = @{ Script = 'Configurations\IIS10STIG.ps1';              Function = 'iis10stig'              }
    'Apache2.4'    = @{ Script = 'Configurations\Apache24STIG.ps1';           Function = 'apache24stig'           }
    'AdobeAcrobat' = @{ Script = 'Configurations\AdobeAcrobatSTIG.ps1';       Function = 'adobeacrobatstig'       }
    'DefenderAV'        = @{ Script = 'Configurations\DefenderAVSTIG.ps1';         Function = 'defenderavstig'         }
    'DotNetFramework40' = @{ Script = 'Configurations\DotNetFramework40STIG.ps1';  Function = 'dotnetframework40stig'  }
    'Edge'              = @{ Script = 'Configurations\EdgeSTIG.ps1';               Function = 'edgestig'               }
}

# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
try {
    Write-Log "========== bootstrap started on $env:COMPUTERNAME =========="
    Write-Log "dscroot : $dscroot"
    Write-Log "log     : $logfile"

    # -----------------------------------------------------------------------
    # step 0: archive previous install if one exists
    # -----------------------------------------------------------------------
    Write-Log "--- step 0: checking for previous install ---"

    # check for a version file left by a prior run -- if found, archive scripts and configs before overwriting so rollback is possible
    $previousversionfile = Join-Path $dscroot 'VERSION'
    if (Test-Path $previousversionfile) {
        try {
            # read the previous version number from the json version file to use as a human-readable archive folder name
            $prevversion = (Get-Content $previousversionfile -Raw | ConvertFrom-Json).PackageVersion
            $archivename = "v${prevversion}_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
            $archivedest = Join-Path $dscroot "History\$archivename"

            $null = New-Item -ItemType Directory -Path $archivedest -Force

            # iterate each item in the archive list -- skips modules (too large) and runtime folders, copies scripts and configs only
            $toarchive = @('Bootstrap.ps1','Apply.ps1','DriftTest.ps1','VERSION','Configurations')
            foreach ($item in $toarchive) {
                $itempath = Join-Path $dscroot $item
                # check each item path exists before attempting copy -- missing items are silently skipped rather than erroring
                if (Test-Path $itempath) {
                    Copy-Item -Path $itempath -Destination $archivedest -Recurse -Force
                }
            }

            Write-Log "previous v$prevversion archived to History\$archivename"
        }
        catch {
            # archiving failure is non-fatal -- log the warning and continue with install rather than blocking the whole bootstrap
            Write-Log "could not archive previous install (non-fatal) : $_" 'warn'
        }
    }
    else {
        Write-Log "no previous install detected - fresh deployment"
    }

    # -----------------------------------------------------------------------
    # step 1: install vendored modules
    # -----------------------------------------------------------------------
    Write-Log "--- step 1: installing vendored modules ---"

    $modulesource = Join-Path $dscroot 'Modules'
    $moduledest   = "$env:ProgramFiles\WindowsPowerShell\Modules"

    # check the vendored modules folder exists inside the extracted package -- if missing the zip was incomplete, abort
    if (-not (Test-Path $modulesource)) {
        throw "module source path not found: $modulesource"
    }

    # iterate each module subdirectory under modulesource -- removes any stale existing version first, then copies the vendored version into the system module path
    Get-ChildItem -Path $modulesource -Directory | ForEach-Object {
        $destpath = Join-Path $moduledest $_.Name
        # check if this module already exists in the system path -- remove it first to avoid stale file conflicts before copying the new version
        if (Test-Path $destpath) {
            Write-Log "removing existing module: $($_.Name)"
            Remove-Item -Path $destpath -Recurse -Force
        }
        Copy-Item -Path $_.FullName -Destination $destpath -Recurse -Force
        Write-Log "installed: $($_.Name)"
    }

    Write-Log "all modules installed"

    # -----------------------------------------------------------------------
    # step 1a: enable tcp/ip netbios helper (lmhosts) service
    # -----------------------------------------------------------------------
    # earlier baselines disabled lmhosts (start=4) which killed nbt short name resolution
    # on non domain hosts (net use \\shortname\share returned network path not found even
    # when the share was up). enable it here so short name resolution works immediately;
    # the enablenetbioshelper Registry resource in each os config keeps it enabled through
    # lcm applyandautocorrect passes.
    Write-Log "--- step 1a: enabling tcp/ip netbios helper (lmhosts) ---"
    try {
        Set-Service -Name 'lmhosts' -StartupType Automatic -ErrorAction Stop
        Start-Service -Name 'lmhosts' -ErrorAction Stop
        $lmstate = Get-Service -Name 'lmhosts'
        Write-Log "lmhosts service: status=$($lmstate.Status), startuptype=automatic"
    }
    catch {
        Write-Log "could not enable lmhosts service (non-fatal) : $($_ -replace '[\r\n]+',' ')" 'warn'
    }

    # -----------------------------------------------------------------------
    # step 1b: import dod certificate bundles
    # -----------------------------------------------------------------------
    # powerstig models the dod root ca and cross cert rules via CertificateDsc but
    # cannot satisfy them on its own (the resource needs cert files on disk and no
    # path is passed through the composite). we import the certs directly from .p7b
    # bundles shipped in Certs\ into the local machine cert stores before lcm runs,
    # then skip the corresponding rules in the ws configs. routing is by cert content
    # not filename so disa bundle renames do not break the step: self-signed dod roots
    # -> Root store, cross certs issued by interop/cceb roots -> Disallowed store.
    # covered rules: V-225021/22/23 (ws2016), V-205648/49/50 (ws2019),
    # V-254442/43/44 (ws2022). non-fatal throughout -- a missing Certs\ folder or a
    # bad .p7b should not abort bootstrap; scap will flag any gap at scan time.
    Write-Log "--- step 1b: importing dod certificate bundles ---"

    $certssrc = Join-Path $dscroot 'Certs'
    if (-not (Test-Path $certssrc)) {
        Write-Log "Certs folder not found at $certssrc -- dod cert rules will fail scap" 'warn'
    } else {
        $p7bfiles = @(Get-ChildItem -Path $certssrc -Filter '*.p7b' -File -ErrorAction SilentlyContinue)
        if ($p7bfiles.Count -eq 0) {
            Write-Log "no .p7b files in $certssrc -- dod cert rules will fail scap" 'warn'
        }

        $rootadds       = 0
        $disallowedadds = 0
        $skipped        = 0

        foreach ($p7b in $p7bfiles) {
            try {
                # X509Certificate2Collection.Import parses a .p7b (pkcs7 signed data)
                # into a collection of X509Certificate2 instances
                $collection = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
                $collection.Import($p7b.FullName)
                Write-Log "loaded $($p7b.Name): $($collection.Count) certs"
            } catch {
                Write-Log "failed to load $($p7b.Name) (non-fatal): $($_ -replace '[\r\n]+',' ')" 'warn'
                continue
            }

            foreach ($cert in $collection) {
                # routing by issuer: cross certs issued by interop/cceb roots go to Disallowed.
                # self-signed dod root cas (Issuer == Subject, CN=DoD Root CA N) go to Root.
                # anything else is logged and skipped so unexpected bundle contents are visible.
                $storename = $null
                if ($cert.Issuer -match 'CN=(DoD Interoperability|US DoD CCEB Interoperability) Root CA') {
                    $storename = 'Disallowed'
                } elseif ($cert.Subject -match 'CN=DoD Root CA \d' -and $cert.Issuer -eq $cert.Subject) {
                    $storename = 'Root'
                } else {
                    Write-Log "skipped cert: subject=$($cert.Subject), thumbprint=$($cert.Thumbprint)" 'warn'
                    $skipped++
                    continue
                }

                try {
                    # X509Store.Add is idempotent -- adding a cert that is already
                    # present is a no-op, so re-running bootstrap does not duplicate
                    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($storename, 'LocalMachine')
                    $store.Open('ReadWrite')
                    $store.Add($cert)
                    $store.Close()

                    if ($storename -eq 'Root') { $rootadds++ } else { $disallowedadds++ }
                    $cn = ($cert.Subject -replace ',.*$','')
                    Write-Log "imported $cn -> $storename (thumbprint $($cert.Thumbprint))"
                } catch {
                    Write-Log "failed to add cert to $storename store (non-fatal): $($_ -replace '[\r\n]+',' ')" 'warn'
                }
            }
        }

        Write-Log "cert import complete: Root=+$rootadds, Disallowed=+$disallowedadds, skipped=$skipped"
    }

    # -----------------------------------------------------------------------
    # step 2: configure lcm
    # -----------------------------------------------------------------------
    Write-Log "--- step 2: configuring local configuration manager ---"

    # define the lcm meta-configuration inline -- push mode means configs are applied manually rather than pulled from a server.
    # applyandautocorrect enforces desired state every 15 minutes rather than just monitoring for drift
    [DSCLocalConfigurationManager()]
    Configuration lcmsettings {
        Node localhost {
            Settings {
                RefreshMode                    = 'push'
                ConfigurationMode              = 'applyandautocorrect'
                RebootNodeIfNeeded             = $true
                ActionAfterReboot              = 'continueconfiguration'
                ConfigurationModeFrequencyMins = 15
                AllowModuleOverwrite           = $true
            }
        }
    }

    $lcmpath = Join-Path $dscroot 'LCM'
    $null    = New-Item -ItemType Directory -Path $lcmpath -Force

    # compile the lcm meta-configuration to a meta-mof file, then apply it to the local lcm via Set-DscLocalConfigurationManager
    lcmsettings -OutputPath $lcmpath | Out-Null
    Set-DscLocalConfigurationManager -Path $lcmpath -Force -Verbose
    Write-Log "lcm configured (mode: applyandmonitor, push)"

    # -----------------------------------------------------------------------
    # step 3: detect installed products and compile mofs
    # -----------------------------------------------------------------------
    Write-Log "--- step 3: detecting installed products ---"

    $mofpath = Join-Path $dscroot 'MOF'
    $null    = New-Item -ItemType Directory -Path $mofpath -Force

    $targets = Get-StigTargets
    Write-Log "detected targets: $($targets -join ', ')"

    $compiled = 0

    # oracle database stig exists only as a manual checklist -- disa has not released automated
    # benchmark content for it and powerstig has no oracle database parser. detection is kept
    # so the log shows oracle is present, but no mof is compiled for it.
    $manualonlytargets = @('Oracle12c', 'Oracle19c')

    # iterate each detected target -- strip the :role suffix for map lookup, pass role as parameter for os configs
    foreach ($target in $targets) {
        $targetkey = $target -replace ':.*$', ''
        $osrole    = if ($target -match ':(.+)$') { $matches[1] } else { $null }

        if ($manualonlytargets -contains $targetkey) {
            Write-Log "$targetkey detected -- oracle database stig is a manual checklist only, no dsc automation available, skipping mof compilation"
            continue
        }

        if (-not $configmap.Contains($targetkey)) {
            Write-Log "no config mapped for detected target: $targetkey -- skipping" 'warn'
            continue
        }

        $cfg        = $configmap[$targetkey]
        $scriptpath = Join-Path $dscroot $cfg.Script

        # skip targets where the config script doesn't exist -- this is expected when a product is installed but no stig config has been authored yet
        if (-not (Test-Path $scriptpath)) {
            Write-Log "config script not found for $targetkey -- skipping: $scriptpath" 'warn'
            continue
        }

        Write-Log "compiling mof for: $targetkey"

        # dot-source the configuration script to load its Configuration block into scope, then call it to produce the mof
        . $scriptpath

        $mofsubpath = Join-Path $mofpath $targetkey
        $null = New-Item -ItemType Directory -Path $mofsubpath -Force

        # os configs accept -osrole to switch between member server and dc rule sets.
        # sql configs: default instance uses localhost,1433 (port in server name forces tcp via smo).
        # named instances use localhost\INSTANCE with no port -- powerstig splits on backslash so
        # appending a port would land in instancename and break sqlprotocol wmi lookup. shared memory
        # handles the local connection for named instances without needing a port.
        # non-os/non-sql configs take only nodename and outputpath.
        if ($targetkey -match '^WS' -and $osrole) {
            # windows configs accept -hassql so the v-205737/v-224835/v-254254 RegistryAccessEntry rules (hklm:\software, hklm:\security, hklm:\system acls) can be skipped on hosts where sql server is installed. sql installs add a service sid to hklm:\system which drifts the powerstig baseline but passes scc scap scans -- lcm would otherwise thrash this rule every 15 min.
            $hassql = @($targets | Where-Object { $_ -match '^SQL\d' }).Count -gt 0
            & $cfg.Function -NodeName 'localhost' -OsRole $osrole -HasSQL $hassql -OutputPath $mofsubpath
        } elseif ($targetkey -eq 'DefenderAV') {
            # forward bootstrap-level risk knobs to the defender config. defaults: AsrMode=Audit, AggressivePua=$false. flip explicitly when promoting from dev to prod.
            & $cfg.Function -NodeName 'localhost' -AggressivePua $aggressivepua -AsrMode $asrmode -OutputPath $mofsubpath
        } elseif ($targetkey -match '^SQL') {
            $rawinstance = if ($target -match ':(.+)$') { $matches[1] } else { 'MSSQLSERVER' }
            if ($rawinstance -eq 'MSSQLSERVER') {
                # default instance: port in server name forces tcp through smo without breaking instancename
                $sqlserverinstance = 'localhost,1433'
            } else {
                # named instance: no port -- port appended after backslash ends up in instancename via powerstig split
                $sqlserverinstance = "localhost\$rawinstance"
            }
            & $cfg.Function -NodeName 'localhost' -ServerInstance $sqlserverinstance -OutputPath $mofsubpath
        } else {
            & $cfg.Function -NodeName 'localhost' -OutputPath $mofsubpath
        }

        $moffile = Get-ChildItem -Path $mofsubpath -Filter '*.mof' | Select-Object -First 1
        if (-not $moffile) {
            throw "mof compilation produced no output for $targetkey in $mofsubpath"
        }

        Write-Log "mof compiled: $($moffile.FullName)"
        $compiled++
    }

    # abort if nothing compiled -- means detection found products but no matching config scripts exist yet
    if ($compiled -eq 0) {
        throw "no mofs compiled -- no matching config scripts found for detected targets: $($targets -join ', ')"
    }

    Write-Log "========== bootstrap complete. $compiled mof(s) compiled. =========="

    # -----------------------------------------------------------------------
    # step 4: pre-create C:\Audits for powerstig sql audit object
    # -----------------------------------------------------------------------
    # powerstig's SqlServer resource drops and recreates the STIG_AUDIT server audit object
    # pointing to C:\Audits\. create the directory now so the first apply does not fail
    $auditsdir = 'C:\Audits'
    if (-not (Test-Path $auditsdir)) {
        $null = New-Item -ItemType Directory -Path $auditsdir -Force
        Write-Log "created sql audit directory: $auditsdir"
    }

    # -----------------------------------------------------------------------
    # step 5: register startup scheduled task for reboot persistence
    # -----------------------------------------------------------------------
    # in push mode the lcm enforces config every 15 minutes once it has a pending configuration,
    # but after a hard reboot the lcm may not have a config in memory yet.
    # a startup scheduled task ensures Apply.ps1 runs as SYSTEM on every boot so
    # stigs are re-enforced even if the lcm cache was cleared or the vm was rebuilt.
    Write-Log "--- step 5: registering startup scheduled task ---"
    $applyscript  = Join-Path $dscroot 'Apply.ps1'
    $taskaction   = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument "-NonInteractive -NoProfile -ExecutionPolicy Bypass -File `"$applyscript`""
    $tasktrigger  = New-ScheduledTaskTrigger -AtStartup
    $taskprincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
    Register-ScheduledTask -TaskName 'DSC-ApplyOnBoot' `
        -Action $taskaction -Trigger $tasktrigger -Principal $taskprincipal -Force | Out-Null
    Write-Log "scheduled task 'DSC-ApplyOnBoot' registered (runs Apply.ps1 as SYSTEM at startup)"

    # -----------------------------------------------------------------------
    # step 6: apply configuration
    # -----------------------------------------------------------------------
    Write-Log "--- step 6: invoking Apply.ps1 ---"
    if (Test-Path $applyscript) {
        & $applyscript -dscroot $dscroot
    } else {
        Write-Log "Apply.ps1 not found at $applyscript -- run it manually to enforce configuration" 'warn'
    }
}
catch {
    Write-Log "fatal error: $($_ -replace '[\r\n]+',' ')" 'error'
    Write-Log "stack trace: $($_.ScriptStackTrace -replace '[\r\n]+',' | ')" 'error'
    exit 1
}


