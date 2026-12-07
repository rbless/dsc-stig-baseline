#Requires -Module PowerSTIG
<#
.SYNOPSIS
    dsc configuration for windows server 2019 stig baseline.

.DESCRIPTION
    uses PowerSTIG to apply the disa stig for windows server 2019.
    additional registry hardening is layered on top for items outside the stig scope.

.PARAMETER nodename
    target node name. defaults to 'localhost' for push-mode local application.

.PARAMETER osrole
    ms = member server (default)
    dc = domain controller

.NOTES
    to check available stig versions bundled with your powerstig version, run:
        Get-StigList -OsVersion 2019
    update stigversion below to match the latest available.
#>

Configuration windowsserver2019stig {
    param (
        [string]$nodename = 'localhost',

        [ValidateSet('ms', 'dc')]
        [string]$osrole = 'ms',

        [bool]$hassql = $false
    )

    Import-DscResource -ModuleName PowerSTIG
    Import-DscResource -ModuleName PSDscResources
    Import-DscResource -ModuleName AuditPolicyDsc

    ##### build skip list at configuration scope so the sql-conditional block below can append to it before the WindowsServer resource consumes it. V-205737.a/.b/.c (RegistryAccessEntry on HKLM:\SOFTWARE, HKLM:\SECURITY, HKLM:\SYSTEM) are skipped when a sql engine is present: hklm:\system acl diverges from powerstig baseline due to a sql server install adding a service sid. this causes SCC SCAP scans to pass while LCM notes drift. known friction between the two softwares. #####
    $skiprules = @(
        'V-205733',  # deny log on through remote desktop services - blocks local accounts, not applicable to gapped/avd environment
        'V-205672',  # deny access to this computer from the network - default includes local account, blocks rdp on standalone vms
        'V-205800',  # windows time service - no external ntp reachable in gapped environment
        'V-205912',  # smart card removal lock - smart cards not used in avd, local logon only
        'V-205842',  # fips algorithm policy - not required in this environment
        'V-205632',  # logon banner caption - dod-only values not applicable, replaced with dos caption via registry resource below
        'V-205648.a',  # dod root ca 3 -- imported by Bootstrap step 1b from Certs\*.p7b
        'V-205648.b',  # dod root ca 4 -- imported by Bootstrap step 1b
        'V-205648.c',  # dod root ca 5 -- imported by Bootstrap step 1b
        'V-205648.d',  # dod root ca 6 -- imported by Bootstrap step 1b
        'V-205649',    # dod interoperability cross cert -- imported to Disallowed by Bootstrap step 1b
        'V-205650.a',  # dod cceb interoperability cross cert -- imported to Disallowed by Bootstrap step 1b
        'V-205650.b'   # dod cceb interoperability cross cert -- imported to Disallowed by Bootstrap step 1b
    )
    if ($hassql) { $skiprules += @('V-205737.a','V-205737.b','V-205737.c') }

    Node $nodename {

        # ---------------------------------------------------------------
        # disa stig — windows server 2019
        # run Get-StigList to confirm the latest stigversion available.
        # ---------------------------------------------------------------

        ##### applies the full disa stig for windows server 2019 via the powerstig WindowsServer resource — osrole switches between member server and domain controller rule sets #####
        WindowsServer baselinestig {
            OsVersion   = '2019'
            OsRole      = $osrole
            StigVersion = '3.7'
            SkipRule    = $skiprules
            # override banner body text with dos-approved legal notice (v-205631)
            # v-205632 (caption) is skipped above and set directly via registry resource below
            OrgSettings = @{
                'V-205631' = @{
                    ValueData = 'You are accessing a U.S. Government information system, which includes (1) this computer, (2) this computer network, (3) all computers connected to this network, and (4) all devices and storage media attached to this network or to a computer on this network. This information system is provided for U.S. Government-authorized use only. Unauthorized or improper use of this system may result in disciplinary action, as well as civil and criminal penalties. By using this information system, you understand and consent to the following: You have no reasonable expectation of privacy regarding any communications or data transiting or stored on this information system. At any time, and for any lawful government purpose, the government may monitor, intercept, and search and seize any communication or data transiting or stored on this information system. Any communications or data transiting or stored on this information system may be disclosed or used for any lawful government purpose. Nothing herein consents to the search or seizure of a privately-owned computer or other privately owned communications device, or the contents thereof, that is in the system user home. Opening e-mails from unknown/unconfirmed websites may open the Department''s systems to malware.'
                }
                ##### v-205797 security event log max size. stig min is 196608 KB. bumped to 1048576 (1 GB) because the powerstig default was not landing in actual registry on the 2026-11-12 scan. #####
                'V-205797' = @{
                    ValueData = '1048576'
                }
                ##### v-205910 rename built in guest account. default org value was empty so the rename was skipped. 'DisabledGuest' makes the state obvious. #####
                'V-205910' = @{
                    OptionValue = 'DisabledGuest'
                }
            }
        }

        # ---------------------------------------------------------------
        # disa stig — windows defender firewall with advanced security
        # ---------------------------------------------------------------

        ##### applies the windows defender firewall stig via the powerstig WindowsFirewall resource. 38 of 39 rules automated via registry; v-242009 (limit inbound access to authorized management systems) is dscresource=none and requires manual verification. the six log file size orgsettings rules (domain/private/public profiles, both registry paths each) are set to 16384 — the stig-required minimum (>= 16384). no skip rules needed. #####
        WindowsFirewall baselinefirewall {
            StigVersion = '2.2'
            OrgSettings = @{
                'V-241994.a' = @{ ValueData = '16384' }  # domain profile log size — Policies hive
                'V-241994.b' = @{ ValueData = '16384' }  # domain profile log size — SharedAccess hive
                'V-241999.a' = @{ ValueData = '16384' }  # private profile log size — Policies hive
                'V-241999.b' = @{ ValueData = '16384' }  # private profile log size — SharedAccess hive
                'V-242006.a' = @{ ValueData = '16384' }  # public profile log size — Policies hive
                'V-242006.b' = @{ ValueData = '16384' }  # public profile log size — SharedAccess hive
            }
        }

        # ---------------------------------------------------------------
        # object access audit subcategories (V-278934-9)
        # PowerSTIG lists these in the processed STIG but all are
        # dscresource=none, so the WindowsServer composite does not
        # enforce them. we add them directly with AuditPolicySubcategory.
        # subcategories generate no events without SACLs on specific
        # objects, so this stays quiet on servers with no auditing
        # SACLs configured.
        # ---------------------------------------------------------------

        ##### v-278934 file system failure #####
        AuditPolicySubcategory audit_filesystem_failure {
            Name      = 'File System'
            AuditFlag = 'Failure'
            Ensure    = 'Present'
        }

        ##### v-278935 file system success #####
        AuditPolicySubcategory audit_filesystem_success {
            Name      = 'File System'
            AuditFlag = 'Success'
            Ensure    = 'Present'
        }

        ##### v-278936 handle manipulation failure #####
        AuditPolicySubcategory audit_handle_failure {
            Name      = 'Handle Manipulation'
            AuditFlag = 'Failure'
            Ensure    = 'Present'
        }

        ##### v-278937 handle manipulation success #####
        AuditPolicySubcategory audit_handle_success {
            Name      = 'Handle Manipulation'
            AuditFlag = 'Success'
            Ensure    = 'Present'
        }

        ##### v-278938 registry failure #####
        AuditPolicySubcategory audit_registry_failure {
            Name      = 'Registry'
            AuditFlag = 'Failure'
            Ensure    = 'Present'
        }

        ##### v-278939 registry success #####
        AuditPolicySubcategory audit_registry_success {
            Name      = 'Registry'
            AuditFlag = 'Success'
            Ensure    = 'Present'
        }

        ##### dos logon banner caption - replaces dod-locked caption from v-205632 with dos-approved text #####
        Registry doscaptionbanner {
            Key       = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
            ValueName = 'LegalNoticeCaption'
            ValueType = 'String'
            ValueData = 'LEGAL NOTICE - WARNING: For Official Use Only'
            Ensure    = 'Present'
            Force     = $true
        }

        ##### disable fips algorithm policy — v-205842 skipped; explicitly set enabled=0 to prevent accidental enforcement #####
        Registry disablefips {
            Key       = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy'
            ValueName = 'Enabled'
            ValueType = 'dword'
            ValueData = '0'
            Ensure    = 'present'
            Force     = $true
        }

        # ---------------------------------------------------------------
        # additional hardening not covered by powerstig
        # ---------------------------------------------------------------

        ##### disable smbv1 — mitigates eternalblue (ms17-010) exploitation #####
        Registry disablesmbv1_server {
            Key       = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
            ValueName = 'SMB1'
            ValueType = 'dword'
            ValueData = '0'
            Ensure    = 'present'
        }

        ##### disable autorun on all drive types #####
        Registry disableautorun {
            Key       = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
            ValueName = 'NoDriveTypeAutoRun'
            ValueType = 'dword'
            ValueData = '255'
            Ensure    = 'present'
        }

        ##### enable tcp/ip netbios helper (lmhosts) - required for nbt short name resolution on non domain hosts. start=2 automatic #####
        Registry enablenetbioshelper {
            Key       = 'HKLM:\SYSTEM\CurrentControlSet\Services\lmhosts'
            ValueName = 'Start'
            ValueType = 'dword'
            ValueData = '2'
            Ensure    = 'present'
            Force     = $true
        }

        ##### disable wdigest — prevents cleartext credential caching in lsass #####
        Registry disablewdigest {
            Key       = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
            ValueName = 'UseLogonCredential'
            ValueType = 'dword'
            ValueData = '0'
            Ensure    = 'present'
        }

        ##### enable lsa protection — marks lsass as a protected process #####
        Registry enablelsaprotection {
            Key       = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
            ValueName = 'RunAsPPL'
            ValueType = 'dword'
            ValueData = '1'
            Ensure    = 'present'
        }

        ##### disable llmnr — prevents responder-style name poisoning #####
        Registry disablellmnr {
            Key       = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
            ValueName = 'EnableMulticast'
            ValueType = 'dword'
            ValueData = '0'
            Ensure    = 'present'
        }

        # ---------------------------------------------------------------
        # ie mode (edge) — pending enterprise site list xml from other team
        # TODO: uncomment once site list url(s) are available
        # ---------------------------------------------------------------

        # ##### enable ie mode in edge — sets integration level to ie mode (1) #####
        # Registry iemode_integrationlevel {
        #     Key       = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
        #     ValueName = 'InternetExplorerIntegrationLevel'
        #     ValueType = 'dword'
        #     ValueData = '1'
        #     Ensure    = 'present'
        # }

        # ##### ie mode site list — path or url to enterprise mode site list xml #####
        # Registry iemode_sitelist {
        #     Key       = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
        #     ValueName = 'InternetExplorerIntegrationSiteList'
        #     ValueType = 'string'
        #     ValueData = ''  # set to \\server\share\sitelist.xml or https:// url
        #     Ensure    = 'present'
        # }
    }
}
