#Requires -Module PowerSTIG
<#
.SYNOPSIS
    dsc configuration for microsoft .net framework 4.0 stig baseline.

.DESCRIPTION
    applies the PowerSTIG DotNetFramework composite resource against the .NET
    Framework 4.0 STIG (StigVersion 2.7). the processed stig contains 18 rules;
    PowerSTIG only automates 6 of them. the other 12 are dscresource=None
    (manual-check rules) and are documented in readme.txt active skip rules
    section for cyber audit trail -- POAM responsibility for those sits with
    the enterprise applications team per the top-down decision not to have
    the DSC maintainers supply mitigation reasoning.

    all 6 automatable rules are now enforced after the 2026-12-04 fleet audit
    cleared V-225223 and V-225238 across the fleet. no SkipRule entries.
      V-225223       (removes any entries under HKLM\SOFTWARE\Microsoft\
                      StrongName\Verification -- fleet audit showed no entries
                      fleet wide, so this is a no op on current state and
                      locks against future bypass registration)
      V-225224       (authenticode State=146432, strict cert validation)
      V-225231.a/.b  (AllowStrongNameBypass=0 on 64-bit and Wow6432Node --
                      disables full-trust strong name bypass)
      V-225238.a/.b  (SchUseStrongCrypto=1 on 64-bit and Wow6432Node -- forces
                      .NET to use OS-default TLS. fleet audit showed already
                      compliant everywhere.)

    SCAP note: V-225238 in the SCAP benchmark also reads SystemDefaultTls
    Versions. PowerSTIG only writes SchUseStrongCrypto. supplemental Registry
    resources are declared below for SystemDefaultTlsVersions=1 on both paths.
    fleet audit showed the value already at 1 fleet wide, so these are no ops
    on apply and exist to lock the value against future drift.

.PARAMETER nodename
    target node name. defaults to 'localhost' for push-mode local application.

.NOTES
    for the manual (dscresource=None) rules, see readme.txt active skip rules
    section. that section carries the EA POAM status per rule.
#>

##### dotnetframework40stig: top-level dsc configuration wrapper around the PowerSTIG DotNetFramework composite resource plus a supplemental SystemDefaultTlsVersions registry pair. applies the full .NET Framework 4.0 STIG automatable surface to the target node with no SkipRule entries. #####
Configuration dotnetframework40stig {
    param (
        [string]$nodename = 'localhost'
    )

    Import-DscResource -ModuleName PowerSTIG
    Import-DscResource -ModuleName PSDscResources

    Node $nodename {

        ##### PowerSTIG DotNetFramework composite -- FrameworkVersion '4' selects the .NET 4.x stig, StigVersion '2.7' pins the processed stig xml. the 12 manual-check rules (dscresource=None) do not require SkipRule entries because the composite never attempts to enforce them in the first place. #####
        DotNetFramework dotnetstig {
            FrameworkVersion = '4'
            StigVersion      = '2.7'
        }

        ##### supplemental to V-225238: PowerSTIG only writes SchUseStrongCrypto but SCAP also reads SystemDefaultTlsVersions on both paths. fleet audit showed already at 1 fleet wide, so these are no ops on apply and lock the value against future drift. #####
        Registry systemdefaulttls_x64 {
            Key       = 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319'
            ValueName = 'SystemDefaultTlsVersions'
            ValueType = 'dword'
            ValueData = '1'
            Ensure    = 'Present'
            Force     = $true
        }

        Registry systemdefaulttls_wow {
            Key       = 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v4.0.30319'
            ValueName = 'SystemDefaultTlsVersions'
            ValueType = 'dword'
            ValueData = '1'
            Ensure    = 'Present'
            Force     = $true
        }
    }
}
