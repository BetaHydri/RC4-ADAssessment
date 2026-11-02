function Show-ManualValidationGuidance {
    <#
    .SYNOPSIS
        Displays manual validation and monitoring guidance for RC4/DES remediation.

    .DESCRIPTION
        Outputs a comprehensive set of manual validation steps and remediation guidance to the
        console, covering event log monitoring setup, Group Policy configuration, account
        remediation, KRBTGT password reset procedures, trust configuration, and reference
        documentation links. This guidance complements the automated assessment findings.

    .EXAMPLE
        Show-ManualValidationGuidance
    #>
    Write-Section "Manual Validation & Monitoring Guidance"

    Write-Host @"

$([System.Char]::ConvertFromUtf32(0x1F4CB)) RECOMMENDED MANUAL VALIDATION STEPS:

1. Event Log Monitoring Setup
   $([string]([char]0x2500) * 60)
   Enable advanced Kerberos auditing on Domain Controllers:

   $([char]0x2022) Group Policy > Computer Configuration > Policies > Windows Settings
     > Security Settings > Advanced Audit Policy Configuration
     > Audit Policies > Account Logon

   $([char]0x2713) Audit Kerberos Authentication Service: Success and Failure
   $([char]0x2713) Audit Kerberos Service Ticket Operations: Success and Failure

   Event IDs to monitor:
   $([char]0x2022) 4768: TGT Request (TicketEncryptionType field)
   $([char]0x2022) 4769: Service Ticket Request (TicketEncryptionType field)

   Encryption Type Values:
   $([char]0x2022) 0x1 or 0x3: DES (CRITICAL - should be 0)
   $([char]0x2022) 0x17: RC4-HMAC (WARNING - should be 0)
   $([char]0x2022) 0x11 or 0x12: AES (GOOD - expected value)

2. Splunk/SIEM Query Examples
   $([string]([char]0x2500) * 60)

   Splunk query to detect RC4 usage:
   index=windows EventCode=4768 OR EventCode=4769
   | eval EncType=if(TicketEncryptionType="0x17", "RC4",
                     if(TicketEncryptionType="0x3", "DES",
                     if(TicketEncryptionType="0x1", "DES",
                     if(TicketEncryptionType="0x11", "AES128",
                     if(TicketEncryptionType="0x12", "AES256", "Unknown")))))
   | where EncType="RC4" OR EncType="DES"
   | stats count by TargetUserName, EncType
   | sort -count

   This shows which accounts are still using RC4/DES encryption.

3. GPO Validation
   $([string]([char]0x2500) * 60)

   Verify GPO is applied and effective:

   On a Domain Controller:
   PS> gpresult /h C:\gpresult.html
   PS> Start-Process C:\gpresult.html

   Look for: "Network security: Configure encryption types allowed for Kerberos"
   Should show: AES128_HMAC_SHA1, AES256_HMAC_SHA1, Future encryption types
   Should NOT show: DES_CBC_CRC, DES_CBC_MD5, RC4_HMAC_MD5

4. Computer Object Assessment (If Needed)
   $([string]([char]0x2500) * 60)

   Post-November 2022 Update Clarification:

   RC4 fallback ONLY occurs when BOTH conditions are true:
   a) msDS-SupportedEncryptionTypes on CLIENT is set to non-zero value
   b) msDS-SupportedEncryptionTypes on DC does NOT include AES

   If your DCs have AES configured via GPO, client computers will inherit AES
   even if their msDS-SupportedEncryptionTypes attribute is not populated.

   You do NOT need to populate this attribute on all 100,000+ computers if:
   $([char]0x2713) DCs have AES configured (via GPO or attribute)
   $([char]0x2713) Event logs show no RC4 usage (0x17)

   To verify a specific computer:
   PS> Get-ADComputer "COMPUTERNAME" -Properties msDS-SupportedEncryptionTypes

   Value of 0 or empty: Inherits from DC (normal and secure post-Nov 2022)
   Value with 0x4 bit: Has RC4 explicitly set (investigate why)

5. Trust Validation
   $([string]([char]0x2500) * 60)

   Post-November 2022: Trusts default to AES when attribute is not set.

   To verify trust encryption from both sides:
   PS> Get-ADTrust -Filter * | Select-Object Name, msDS-SupportedEncryptionTypes

   If msDS-SupportedEncryptionTypes is 0 or empty: Uses AES (secure)
   If set to 0x18: Explicitly configured for AES-only (secure, recommended)
   If set to 0x1C: Explicit RC4 exception with AES (review - remove RC4 when possible)
   If includes 0x4 without AES: RC4-only (critical - investigate)

6. KRBTGT Account & Service Account Hygiene
   $([string]([char]0x2500) * 60)

   KRBTGT Password Rotation:
   $([char]0x2022) The KRBTGT password encrypts all TGTs in the domain
   $([char]0x2022) If never rotated since pre-AES era, only RC4/DES keys may exist
   $([char]0x2022) Microsoft recommends rotation at least every 180 days
   $([char]0x2022) AD retains the CURRENT and PREVIOUS KRBTGT password (N and N-1)
   $([char]0x2022) Rotate TWICE to flush out old keys entirely

   $([char]0x26A0) KRBTGT Rotation Step-by-Step Procedure:

   a) Pre-Rotation Checks:
      $([char]0x2022) Confirm ALL Domain Controllers are online and replicating
        PS> repadmin /replsummary
        PS> Get-ADDomainController -Filter * | ForEach-Object {
              Test-Connection `$_.HostName -Count 1 -Quiet }
      $([char]0x2022) Note the current password age:
        PS> Get-ADUser krbtgt -Properties PasswordLastSet |
            Select-Object Name, PasswordLastSet

   b) First Rotation:
      PS> # Reset the KRBTGT password (generates new AES/RC4 keys)
      PS> Reset-ADAccountPassword -Identity krbtgt -NewPassword `
            (ConvertTo-SecureString (New-Guid).Guid -AsPlainText -Force) -Reset
      $([char]0x2022) Alternative using AD Users & Computers:
        Right-click krbtgt > Reset Password > enter random complex password
      $([char]0x2022) After reset, AD still accepts tickets encrypted with the
        PREVIOUS password (N-1), so existing TGTs remain valid.

   c) Wait for Replication:
      $([char]0x2022) Wait at LEAST 10-12 hours (or 2x the maximum TGT lifetime,
        which defaults to 10 hours) so all outstanding TGTs expire.
      $([char]0x2022) Verify the password change has replicated to ALL DCs:
        PS> Get-ADDomainController -Filter * | ForEach-Object {
              Get-ADUser krbtgt -Server `$_.HostName -Properties PasswordLastSet |
              Select-Object @{N='DC';E={`$_.DistinguishedName.Split(',')[1]}},
                            PasswordLastSet }
      $([char]0x2022) Monitor for Kerberos errors (Event IDs 4768/4769 failures,
        Event ID 4771 with failure code 0x18 = bad password).
      $([char]0x2022) If you see widespread authentication failures, do NOT
        proceed with the second rotation; investigate first.

   d) Second Rotation:
      PS> # Second reset flushes out the old N-1 password entirely
      PS> Reset-ADAccountPassword -Identity krbtgt -NewPassword `
            (ConvertTo-SecureString (New-Guid).Guid -AsPlainText -Force) -Reset
      $([char]0x2022) After this, only the two newest passwords are valid.
        Any tickets from the original (pre-rotation) key are now invalid.
      $([char]0x2022) Wait for replication again and monitor for errors.

   e) Post-Rotation Validation:
      PS> # Verify the new password date
      PS> Get-ADUser krbtgt -Properties PasswordLastSet, `
            'msDS-SupportedEncryptionTypes' |
            Select-Object Name, PasswordLastSet, msDS-SupportedEncryptionTypes
      PS> # Confirm no authentication errors in event logs
      PS> Get-WinEvent -FilterHashtable @{LogName='Security';Id=4771;
            StartTime=(Get-Date).AddHours(-2)} -ErrorAction SilentlyContinue |
            Where-Object { `$_.Message -match 'krbtgt' }

   $([char]0x26A0) Important Caveats:
   $([char]0x2022) NEVER rotate KRBTGT more than twice in quick succession
   $([char]0x2022) Golden Ticket attacks are invalidated by a double rotation
   $([char]0x2022) Azure AD Connect / Entra Connect: rotation is safe as it
     does not use Kerberos TGTs for cloud sync
   $([char]0x2022) Read-Only DCs (RODCs) have their own krbtgt_XXXXX accounts;
     these are rotated independently if needed
   $([char]0x2022) Consider using Microsoft's official KRBTGT reset script:
     https://github.com/microsoft/New-KrbtgtKeys.ps1

   $([char]0x26A0) Linux / Kerberos Keytab Impact:
   $([char]0x2022) KRBTGT or service account password rotation INVALIDATES
     any Kerberos keytab files generated from that account's previous password.
   $([char]0x2022) Linux services using AD-based Kerberos AES256 authentication
     (Apache, Nginx, SSSD, Samba, PostgreSQL, IBM WebSphere, etc.) will fail
     to authenticate until their keytab files are regenerated.
   $([char]0x2022) After password rotation, regenerate keytabs:
      # From Windows (for a service account, e.g. HTTP/linux.domain.com):
      PS> ktpass -princ HTTP/linux.domain.com@DOMAIN.COM ``
            -mapuser DOMAIN\svc_linux -pass <NewPassword> ``
            -crypto AES256-SHA1 -ptype KRB5_NT_PRINCIPAL ``
            -out c:\temp\linux.keytab
      # From Linux:
      `$ ktutil
      ktutil: addent -password -p HTTP/linux.domain.com@DOMAIN.COM ``
               -k 1 -e aes256-cts-hmac-sha1-96
      ktutil: wkt /etc/krb5.keytab
   $([char]0x2022) Always test with: kinit -kt /etc/krb5.keytab <principal>
   $([char]0x2022) If AES256 keytab fails, verify the account's
     msDS-SupportedEncryptionTypes includes 0x10 (AES256) and that the
     password was reset AFTER setting the encryption type.
   $([char]0x2022) References:
     - Active Directory Hardening Series Part 4 - Enforcing AES:
       https://techcommunity.microsoft.com/blog/yourwindowsserverpodcast/active-directory-hardening-series---part-4---enforcing-aes-for-kerberos/4260477
     - ktpass command reference:
       https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/ktpass
     - Kerberos SSO with Apache on Linux (keytab creation):
       https://docs.active-directory-wp.com/Networking/Single_Sign_On/Kerberos_SSO_with_Apache_on_Linux.html
     - Configure AD authentication with SQL Server on Linux (keytab tutorial):
       https://learn.microsoft.com/en-us/sql/linux/sql-server-linux-ad-auth-adutil-tutorial

   Check KRBTGT:
   PS> Get-ADUser krbtgt -Properties PasswordLastSet, msDS-SupportedEncryptionTypes |
       Select-Object Name, PasswordLastSet, msDS-SupportedEncryptionTypes

   Service Accounts with RC4/DES:
   PS> Get-ADUser -Filter 'ServicePrincipalName -like "*"' -Properties `
       msDS-SupportedEncryptionTypes, PasswordLastSet, ServicePrincipalName |
       Where-Object { `$_.'msDS-SupportedEncryptionTypes' -band 4 -and
                       -not (`$_.'msDS-SupportedEncryptionTypes' -band 0x18) } |
       Select-Object Name, PasswordLastSet, msDS-SupportedEncryptionTypes

   Remove USE_DES_KEY_ONLY flag:
   PS> Get-ADUser -Filter 'UserAccountControl -band 2097152' |
       ForEach-Object { Set-ADAccountControl `$_ -UseDESKeyOnly `$false }

   Update service accounts to AES:
   PS> Set-ADUser "ServiceAccount" -Replace @{'msDS-SupportedEncryptionTypes'=0x18}
   # For gMSA/sMSA/dMSA use Set-ADServiceAccount instead of Set-ADUser
   # Then reset the password (AES keys generated automatically on DFL >= 2008)
   # IMPORTANT: After changing encryption types, purge cached tickets:
   # CMD> klist purge
   # Then test access to the application
   # IMPORTANT: If this service account is used by Linux services with a
   # keytab, regenerate the keytab file after updating encryption types
   # and resetting the password (see Linux/Kerberos Keytab Impact above).

7. RC4 Disablement Timeline & Registry Keys (CVE-2026-20833)
   $([string]([char]0x2500) * 60)

   $([char]0x26A0) CRITICAL TIMELINE (status: enforcement is ACTIVE since the July 2026 update;
   verify against current Microsoft guidance, KB5073381):
   $([char]0x2022) January 2026: Security updates add RC4DefaultDisablementPhase
     registry key. Audit events (KDCSVC 201-209) logged in System log.
     Set to 2 on all DCs to enable Enforcement mode.
   $([char]0x2022) April 2026: Enforcement phase - DefaultDomainSupportedEncTypes
     defaults to AES-only (0x18). Manual rollback still possible.
   $([char]0x2022) July 2026: Full enforcement - RC4DefaultDisablementPhase
     registry key removed / no longer read. RC4 blocked for all accounts
     without explicit RC4 in msDS-SupportedEncryptionTypes.
     IMPORTANT: Even with full enforcement active, two escape hatches remain:
     (a) Set msDS-SupportedEncryptionTypes explicitly on the affected
         account (e.g. 0x1C for RC4+AES exception).
     (b) Set DefaultDomainSupportedEncTypes on the DC to include RC4
         (e.g. 0x1C) -- INSECURE, use only as emergency measure.

   $([char]0x26A0) THE THREE CRITERIA FOR IMPACT (Emergency Triage):
   A service ticket request will ONLY break if ALL THREE are met:
   1) Enforcement mode is active (April 2026+ update installed, DC not
      set to Audit mode via RC4DefaultDisablementPhase = 1). With the
      July 2026+ update this is always true: the key is no longer read.
   2) The target service account does NOT have an explicit
      msDS-SupportedEncryptionTypes defined (attribute is 0 or NULL).
   3) The DefaultDomainSupportedEncTypes registry key is NOT defined
      on the KDC (no admin override in place).
   If ANY ONE of these criteria is not met, the request is unaffected.
   To restore service in an emergency: break one of the three criteria.

   $([char]0x26A0) KDCSVC events 201-209 are generated ONLY for service ticket
   (TGS) requests, NOT for Ticket Granting Ticket (TGT) requests. This
   means TGT-level failures (e.g. a Server 2025 DC refusing RC4 TGTs)
   produce NO KDCSVC events. Check Security event 4768 for TGT failures.

   Registry Keys to Configure:
   $([char]0x2022) HKLM\SYSTEM\CurrentControlSet\Services\Kdc

   a) RC4DefaultDisablementPhase (DWORD):
      $([char]0x2022) Value = 0: RC4 disablement not active
      $([char]0x2022) Value = 1: Audit mode only (logs KDCSVC events but allows RC4)
      $([char]0x2022) Value = 2: Enforcement mode (blocks RC4 for default accounts)
      $([char]0x2022) Deploy to ALL Domain Controllers after January 2026 updates
      $([char]0x2022) LEGACY: values 0/1/2 are only honored on DCs WITHOUT the July 2026
        (or later) update. On updated DCs the key is no longer read.
      PS> Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc' `
            -Name 'RC4DefaultDisablementPhase' -Value 2 -Type DWord

   b) DefaultDomainSupportedEncTypes (DWORD):
      $([char]0x2022) Controls default encryption types for the domain
      $([char]0x2022) After April 2026 updates, defaults to 0x18 (AES-only)
      $([char]0x2022) Should be set to 0x18 (24) for AES-only (recommended)
      $([char]0x2022) Do NOT set to 0x1C domain-wide unless absolutely necessary
        - this leaves ALL accounts vulnerable to CVE-2026-20833
        - use per-account msDS-SupportedEncryptionTypes = 0x1C instead
      PS> # Check current value:
      PS> Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc' `
            -Name 'DefaultDomainSupportedEncTypes' -ErrorAction SilentlyContinue

   $([char]0x2022) GPO Preference path for DefaultDomainSupportedEncTypes:
     Computer Configuration > Preferences > Windows Settings > Registry
     > DefaultDomainSupportedEncTypes

   $([char]0x2022) KDCSVC System Event Log Monitoring:
     Monitor events 201-209 (Provider: KDCSVC) in the System log.
     These identify accounts and configurations at risk (warning events
     201/202/205/206/207) and requests now blocked by Enforcement mode
     (error events 203/204/208/209).

   Reference: https://support.microsoft.com/topic/1ebcda33-720a-4da8-93c1-b0496e1910dc

8. Explicit RC4 Exception Workflow (CVE-2026-20833)
   $([string]([char]0x2500) * 60)

   After April 2026 (Enforcement phase), RC4 is blocked for accounts with
   default encryption configuration. Since the July 2026 update, the RC4DefaultDisablementPhase
   registry key is no longer read. Use this workflow for exceptions:

   a) Step 1: Try AES First
      PS> # Set account to AES-only
      PS> Set-ADUser "svc_LegacyApp" -Replace @{'msDS-SupportedEncryptionTypes'=0x18}
      # For gMSA/sMSA/dMSA use Set-ADServiceAccount instead of Set-ADUser
      PS> # Reset password (AES keys generated automatically on DFL >= 2008)
      PS> Set-ADAccountPassword "svc_LegacyApp" -Reset
      CMD> klist purge
      $([char]0x2022) Test application access

   b) Step 2: If AES Fails, Add Explicit RC4 Exception
      Per CVE-2026-20833 guidance, use 0x1C (RC4 + AES128 + AES256):

      For USER/SERVICE accounts:
      PS> Set-ADUser "svc_LegacyApp" -Replace @{'msDS-SupportedEncryptionTypes'=0x1C}
      # For gMSA/sMSA/dMSA use Set-ADServiceAccount instead of Set-ADUser
      # 0x1C = RC4 (0x4) + AES128 (0x8) + AES256 (0x10)
      # This allows RC4 ticket encryption while also supporting AES
      PS> Set-ADAccountPassword "svc_LegacyApp" -Reset
      CMD> klist purge
      $([char]0x2022) Test application access

      For COMPUTER accounts (rare but possible):
      PS> Set-ADComputer "LEGACYHOST" -Replace @{'msDS-SupportedEncryptionTypes'=0x1C}
      CMD> klist purge
      $([char]0x2022) Test application access

   c) Last Resort: Domain-Wide RC4 Fallback (INSECURE)
      If per-account exceptions are not feasible:
      PS> Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc' `
            -Name 'DefaultDomainSupportedEncTypes' -Value 0x1C -Type DWord
      $([char]0x26A0) This leaves ALL accounts vulnerable to CVE-2026-20833!
      $([char]0x2022) Only use as temporary measure while migrating to AES

   d) Step 3: Document and Plan
      $([char]0x2022) Document all accounts with explicit RC4 exceptions
      $([char]0x2022) Engage vendors for AES support on third-party systems
      $([char]0x2022) Plan upgrades or replacements for legacy systems
      $([char]0x2022) Set review dates to revisit each exception

   Reference: https://support.microsoft.com/topic/1ebcda33-720a-4da8-93c1-b0496e1910dc

9. Accounts Missing AES Keys in Database
   $([string]([char]0x2500) * 60)

   IMPORTANT: msDS-SupportedEncryptionTypes controls Kerberos TICKET NEGOTIATION
   only. It does NOT control which credential keys are stored in the AD database.
   On any DC with DFL >= 2008, AES keys are always generated during password
   set/change regardless of this attribute. This has been confirmed via DSInternals
   (Get-ADReplAccount) and Event 4768 v2 AccountAvailableKeys field.

   Accounts that only have RC4 keys in the DB are typically:
   $([char]0x2022) Migrated accounts (e.g., ADMT) where only the NT hash was injected
   $([char]0x2022) Accounts whose password was never changed after the DFL was raised to 2008

   Verify actual keys with DSInternals:
   PS> Install-Module DSInternals -Force
   PS> Get-ADReplAccount -SamAccountName '<AccountName>' -Server '<DC>' | Select-Object -ExpandProperty SupplementalCredentials

   The tool dynamically determines the AES threshold date by querying the
   'Read-only Domain Controllers' group creation date (proxy for DFL 2008
   upgrade). This group exists in every domain at DFL 2008+, even without
   RODCs deployed.

   Find affected accounts (including last logon):
   PS> # Determine AES threshold: when was DFL raised to 2008?
   PS> `$rodcGroup = Get-ADGroup 'Read-only Domain Controllers' -Properties Created
   PS> `$aesThreshold = `$rodcGroup.Created  # e.g. 2012-06-15
   PS> Get-ADUser -Filter 'Enabled -eq `$true' -Properties PasswordLastSet, `
       'msDS-SupportedEncryptionTypes', lastLogonTimestamp |
       Where-Object { `$_.PasswordLastSet -lt `$aesThreshold -and
                       (-not `$_.'msDS-SupportedEncryptionTypes' -or
                        `$_.'msDS-SupportedEncryptionTypes' -eq 0) } |
       Select-Object Name, PasswordLastSet, @{N='LastLogon';E={
           if (`$_.lastLogonTimestamp) { [DateTime]::FromFileTime(`$_.lastLogonTimestamp) }
           else { 'Never' }
       }}

   $([char]0x2022) Accounts with recent lastLogonTimestamp: actively in use, prioritize
   $([char]0x2022) Accounts that never logged on or >90 days: consider disabling first

   Remediation Options:

   a) Option 1: Reset Password (Simple)
      $([char]0x2022) Reset password (AES keys generated automatically on DFL >= 2008)
      $([char]0x2022) Update services running under these accounts with new password
      $([char]0x2022) Verify with DSInternals or Event 4768 v2 AccountAvailableKeys

   b) Option 2: Fine-Grained Password Policy (Zero-Disruption)
      Use a temporary FGPP to bypass domain password history requirements,
      allowing you to reset the password with the SAME value. This avoids
      service disruption while generating AES keys.

      Step 1: Create a temporary FGPP (one-time setup):
      PS> New-ADFineGrainedPasswordPolicy -Name 'Temp_AES_Key_Fix' ``
            -Precedence 1 ``
            -PasswordHistoryCount 0 ``
            -MinPasswordAge  '0.00:00:00' ``
            -MaxPasswordAge  '0.00:00:00' ``
            -ComplexityEnabled `$false ``
            -MinPasswordLength 0 ``
            -LockoutThreshold 0 ``
            -ReversibleEncryptionEnabled `$false

      Step 2: Apply FGPP to the target account:
      PS> Add-ADFineGrainedPasswordPolicySubject -Identity 'Temp_AES_Key_Fix' ``
            -Subjects '<AccountName>'

      Step 3: Reset password with the same value:
      PS> Set-ADAccountPassword '<AccountName>' -Reset ``
            -NewPassword (ConvertTo-SecureString '<SamePassword>' -AsPlainText -Force)

      Step 4: Force replication to all DCs:
      CMD> repadmin /syncall /AdePq

      Step 5: Remove FGPP from the account:
      PS> Remove-ADFineGrainedPasswordPolicySubject -Identity 'Temp_AES_Key_Fix' ``
            -Subjects '<AccountName>'

      Step 6: Verify AES keys exist (Event ID 4768 should now show AES):
      PS> Get-ADUser '<AccountName>' -Properties msDS-SupportedEncryptionTypes

   c) Option 3: Explicitly Set AES Encryption Types
      In some cases, resetting the password alone is not enough. If Event ID
      4768 still shows 'Available Keys: RC4' after the password reset, you
      must explicitly set the account's msDS-SupportedEncryptionTypes to AES:

      PS> Set-ADUser '<AccountName>' -Replace @{'msDS-SupportedEncryptionTypes'=0x18}
      # 0x18 (24) = AES128 + AES256
      PS> Set-ADAccountPassword '<AccountName>' -Reset ``
            -NewPassword (ConvertTo-SecureString '<Password>' -AsPlainText -Force)
      CMD> klist purge

      After this, Event ID 4768 should show:
        MSDS-SupportedEncryptionTypes: 0x18 (AES128-SHA96, AES256-SHA96)
        Available Keys: AES-SHA1, RC4

      $([char]0x26A0) The 'Available Keys' field always lists RC4 as available (AD
      stores RC4 keys for all accounts). What matters is that AES is
      listed FIRST and that 0x18 is set on the account.

   $([char]0x26A0) For service accounts, coordinate password reset with
   application teams to avoid service disruptions.
   $([char]0x26A0) For Linux services using keytabs, regenerate keytab files
   after password reset (see Linux/Kerberos Keytab Impact above).

10. Windows Server 2025 & Kerb3961 Library
   $([string]([char]0x2500) * 60)

   Windows Server 2025 (and Windows 11 24H2) introduced the Kerb3961
   library (named after RFC 3961), which fundamentally changes how the
   Kerberos client and KDC select encryption types.

   $([char]0x26A0) CRITICAL BEHAVIORAL CHANGES:
   $([char]0x2022) Server 2025 DCs will NOT issue RC4-encrypted TGTs in ANY mode --
     this is by-design since RTM, separate from the enforcement timeline.
     A client that only supports RC4 will NOT receive a TGT from a
     Server 2025 DC, even before April 2026.
   $([char]0x2022) Implicit RC4 fallback is completely eliminated. If an account lacks
     AES keys, Server 2025 will NOT silently issue an RC4 ticket (unlike
     Server 2022 and earlier). Authentication fails with
     KDC_ERR_ETYPE_NOSUPP.
   $([char]0x2022) The legacy SupportedEncryptionTypes registry key at
     HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters
     is IGNORED by Server 2025. Configuration is now driven by GPO.
   $([char]0x2022) DES is completely removed from the Kerberos stack.

   $([char]0x26A0) IMPORTANT FOR MIGRATION:
   Before promoting a Server 2025 DC, ensure ALL service accounts have
   msDS-SupportedEncryptionTypes updated to support AES (0x18 or 0x1C)
   to avoid authentication outages. This is separate from and in addition
   to the April/July 2026 enforcement timeline.

   The Kerb3961 library exposes long-standing misconfigurations that were
   previously hidden by older KDC behavior (silent RC4 fallbacks). If
   RC4 usage "reappeared" in your environment despite attempts to phase
   it out, Kerb3961 eliminates those hard-coded fallback paths.

11. Microsoft Kerberos-Crypto Tools
   $([string]([char]0x2500) * 60)

   Microsoft provides complementary scripts for RC4 detection:
   $([char]0x2022) Get-KerbEncryptionUsage.ps1 - Detects RC4 usage from events 4768/4769
   $([char]0x2022) List-AccountKeys.ps1 - Lists account encryption key types

   Download from: https://github.com/microsoft/Kerberos-Crypto

   More info: https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-rc4

12. Recommended Monitoring Schedule
   $([string]([char]0x2500) * 60)

   $([char]0x2022) Weekly: Check for RC4/DES events (automated alert)
   $([char]0x2022) Monthly: Review this assessment
   $([char]0x2022) Quarterly: Full security audit including Kerberos encryption
   $([char]0x2022) Before major changes: Re-run assessment

"@ -ForegroundColor White

    Write-Host "`n$([System.Char]::ConvertFromUtf32(0x1F4DA)) Reference Documentation:" -ForegroundColor Cyan
    Write-Host "  $([char]0x2022) KB5021131: Managing Kerberos protocol changes post-November 2022" -ForegroundColor Gray
    Write-Host "  $([char]0x2022) CVE-2026-20833: RC4 KDC service ticket issuance (KB5073381)" -ForegroundColor Gray
    Write-Host "  $([char]0x2022) https://support.microsoft.com/topic/1ebcda33-720a-4da8-93c1-b0496e1910dc" -ForegroundColor Gray
    Write-Host "  $([char]0x2022) https://techcommunity.microsoft.com/blog/askds/what-happened-to-kerberos-authentication-after-installing-the-november-2022oob-u/3696351" -ForegroundColor Gray
    Write-Host "  $([char]0x2022) https://techcommunity.microsoft.com/blog/coreinfrastructureandsecurityblog/decrypting-the-selection-of-supported-kerberos-encryption-types/1628797" -ForegroundColor Gray
    Write-Host "  $([char]0x2022) https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-rc4" -ForegroundColor Gray
    Write-Host "  $([char]0x2022) https://github.com/microsoft/Kerberos-Crypto" -ForegroundColor Gray
}
