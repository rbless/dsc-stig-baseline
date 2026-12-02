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

    of the 6 automatable rules, 3 are enforced by default and 3 are in the
    SkipRule list pending risk assessment:
      ENFORCED: V-225224       (authenticode State=146432, strict cert
                                validation)
                V-225231.a/.b  (AllowStrongNameBypass=0 on 64-bit and
                                Wow6432Node -- disables full-trust strong
                                name bypass)
      SKIPPED:  V-225223       (removes any entries under HKLM\SOFTWARE\
                                Microsoft\StrongName\Verification -- legacy
                                apps may rely on these bypass entries. fleet
                                audit required first.)
                V-225238.a/.b  (SchUseStrongCrypto=1 on 64-bit and Wow6432
                                Node -- forces .NET to use OS-default TLS.
                                known risk on SSIS packages that may depend
                                on TLS 1.0. deferred pending fleet reg state
                                verification and EA TLS 1.0 clearance.)

    SCAP note: V-225238 in the SCAP benchmark also checks SystemDefaultTls
    Versions. PowerSTIG only enforces SchUseStrongCrypto. once V-225238 is
    unblocked by EA, a supplemental Registry resource for SystemDefaultTls
    Versions=1 on both paths may be needed to satisfy the full SCAP check.

.PARAMETER nodename
    target node name. defaults to 'localhost' for push-mode local application.

.NOTES
    for the manual (dscresource=None) rules, see readme.txt active skip rules
    section. that section carries the EA POAM status per rule.
#>

##### dotnetframework40stig: top-level dsc configuration wrapper around the PowerSTIG DotNetFramework composite resource. applies the .NET Framework 4.0 STIG to the target node with a tuned SkipRule set that excludes rules deferred pending fleet audit or EA clearance. #####
Configuration dotnetframework40stig {
    param (
        [string]$nodename = 'localhost'
    )

    Import-DscResource -ModuleName PowerSTIG

    Node $nodename {

        ##### PowerSTIG DotNetFramework composite -- FrameworkVersion '4' selects the .NET 4.x stig, StigVersion '2.7' pins the processed stig xml. SkipRule entries below are the rules deferred pending fleet audit; see this file's header for rationale per rule. the 12 manual-check rules (dscresource=None) do not require SkipRule entries because the composite never attempts to enforce them in the first place. #####
        DotNetFramework dotnetstig {
            FrameworkVersion = '4'
            StigVersion      = '2.7'
            SkipRule         = @(
                'V-225223',    # removes HKLM\SOFTWARE\Microsoft\StrongName\Verification entries. deferred pending fleet audit -- legacy apps may rely on bypass entries. EA to POAM with findings.
                'V-225238.a',  # SchUseStrongCrypto=1 (64-bit). deferred pending EA TLS 1.0 clearance and fleet reg state verification. SSIS packages are the primary risk.
                'V-225238.b'   # SchUseStrongCrypto=1 (Wow6432Node). see V-225238.a.
            )
        }
    }
}
