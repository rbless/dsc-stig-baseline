#Requires -Module PowerSTIG
<#
.SYNOPSIS
    dsc configuration for microsoft edge stig baseline.

.DESCRIPTION
    applies the disa stig for microsoft edge (MS_Edge_STIG v2.4) via the
    powerstig Edge composite resource, plus two parameterized allowlist
    blocks that satisfy manual-only stig rules without blocking enforcement.

    policy writes go to HKLM:\SOFTWARE\Policies\Microsoft\Edge\* via
    RegistryPolicyFile (registry.pol). Edge picks these up on next launch
    or group policy refresh.

.PARAMETER nodename
    target node name. defaults to 'localhost' for push-mode local application.

.PARAMETER smartscreenallowdomains
    list of domains to exempt from SmartScreen reputation checks.
    satisfies V-235722 (manual-only in the STIG). EA fills this with the
    public app FQDN(s) and any internal domains needing SmartScreen bypass.
    default is a placeholder marker -- replace before shipping to prod.

.PARAMETER popupallowedurls
    list of URL patterns allowed to open popups. satisfies V-235753.
    popups are blocked by default via V-235725 (DefaultPopupsSetting=2);
    this allowlist carves exceptions. EA populates with server-app URLs
    that legitimately need popups. default is a placeholder marker.
#>

Configuration edgestig {
    param (
        [string]$nodename = 'localhost',

        [string[]]$smartscreenallowdomains = @('__PUBLIC_FQDN_PLACEHOLDER__'),

        [string[]]$popupallowedurls = @('__POPUP_URL_PLACEHOLDER__')
    )

    Import-DscResource -ModuleName PowerSTIG
    Import-DscResource -ModuleName PSDscResources

    # skip rules -- not enforced by PowerSTIG because they have empty/org-specific
    # values and we do not want to write empty ValueData that overrides existing state.
    # V-235719 ProxySettings -- our servers do not use a proxy for Edge
    # V-235726 ManagedSearchEngines -- unused on server fleet, complex 10-engine list
    $skiprules = @(
        'V-235719',
        'V-235726'
    )

    # watchlist (not skipped, but flag if issues arise):
    # V-235761 AuthSchemes=ntlm,negotiate enforces NTLM/Negotiate only, blocks Basic
    # and Digest. if any internal admin tool or the public app reachable from
    # server-side Edge starts failing auth after deploy, add 'V-235761' to the
    # skiplist above and rebuild.

    Node $nodename {

        # ---------------------------------------------------------------
        # disa stig -- microsoft edge
        # 54 rules via RegistryPolicyFile, 1 via Registry
        # ---------------------------------------------------------------

        Edge baselinestig {
            StigVersion = '2.4'
            SkipRule    = $skiprules
        }

        # ---------------------------------------------------------------
        # V-235722 SmartScreen domain allowlist
        # manual-only in the STIG -- we handle it directly.
        # each list entry becomes a numbered value under the policy key.
        # ---------------------------------------------------------------
        for ($i = 1; $i -le $smartscreenallowdomains.Count; $i++) {
            Registry "smartscreenallow_$i" {
                Key       = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\SmartScreenAllowListDomains'
                ValueName = "$i"
                ValueType = 'String'
                ValueData = $smartscreenallowdomains[$i - 1]
                Ensure    = 'Present'
                Force     = $true
            }
        }

        # ---------------------------------------------------------------
        # V-235753 popup URL allowlist
        # popups blocked by default via V-235725 (DefaultPopupsSetting=2).
        # this list carves exceptions for server apps that need popups.
        # ---------------------------------------------------------------
        for ($i = 1; $i -le $popupallowedurls.Count; $i++) {
            Registry "popupallow_$i" {
                Key       = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\PopupsAllowedForUrls'
                ValueName = "$i"
                ValueType = 'String'
                ValueData = $popupallowedurls[$i - 1]
                Ensure    = 'Present'
                Force     = $true
            }
        }
    }
}
