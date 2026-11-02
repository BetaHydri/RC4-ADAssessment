BeforeAll {
    $script:Version = '4.0.0'
    $script:AssessmentTimestamp = Get-Date

    if (-not (Get-Command 'Get-ADDomain' -ErrorAction SilentlyContinue)) {
        function global:Get-ADDomain { param([string]$Identity, [string]$Server, $ErrorAction) }
    }
    if (-not (Get-Command 'Get-ADDomainController' -ErrorAction SilentlyContinue)) {
        function global:Get-ADDomainController { param([string]$DomainName, [switch]$Discover, [string]$Filter, [string]$Server, $ErrorAction) }
    }
    if (-not (Get-Command 'Get-ADComputer' -ErrorAction SilentlyContinue)) {
        function global:Get-ADComputer { param([string]$Identity, [string]$Filter, [string]$SearchBase, [string[]]$Properties, [string]$Server, $ErrorAction) }
    }
    if (-not (Get-Command 'Get-ADTrust' -ErrorAction SilentlyContinue)) {
        function global:Get-ADTrust { param([string]$Filter, [string[]]$Properties, [string]$Server, $ErrorAction) }
    }
    if (-not (Get-Command 'Get-ADUser' -ErrorAction SilentlyContinue)) {
        function global:Get-ADUser { param([string]$Identity, [string]$Filter, [string[]]$Properties, [string]$SearchBase, [string]$Server, $ErrorAction) }
    }
    if (-not (Get-Command 'Get-ADServiceAccount' -ErrorAction SilentlyContinue)) {
        function global:Get-ADServiceAccount { param([string]$Identity, [string]$Filter, [string[]]$Properties, [string]$Server, $ErrorAction) }
    }
    if (-not (Get-Command 'Get-ADObject' -ErrorAction SilentlyContinue)) {
        function global:Get-ADObject { param([string]$Identity, [string]$Filter, [string]$SearchBase, [string[]]$Properties, [string]$Server, $ErrorAction) }
    }
    if (-not (Get-Command 'Get-GPInheritance' -ErrorAction SilentlyContinue)) {
        function global:Get-GPInheritance { param([string]$Target, [string]$Domain, [string]$Server, $ErrorAction) }
    }
    if (-not (Get-Command 'Test-Connection' -ErrorAction SilentlyContinue)) {
        function global:Test-Connection { param([string]$ComputerName, [int]$Count, [switch]$Quiet, $ErrorAction) $true }
    }
}

Describe 'Invoke-RC4Assessment' {
    BeforeEach {
        Mock -ModuleName 'RC4-ADAssessment' Write-Host {}
        Mock -ModuleName 'RC4-ADAssessment' Write-Warning {}
        Mock -ModuleName 'RC4-ADAssessment' Get-ADDomain {
            [PSCustomObject]@{ DNSRoot = 'contoso.com'; DistinguishedName = 'DC=contoso,DC=com' }
        }
        Mock -ModuleName 'RC4-ADAssessment' Get-ADDomainController { @() }
        Mock -ModuleName 'RC4-ADAssessment' Get-LocalComputerDomainName { $null }
        Mock -ModuleName 'RC4-ADAssessment' Get-ADComputer { $null }
        Mock -ModuleName 'RC4-ADAssessment' Get-ADTrust { $null }
        Mock -ModuleName 'RC4-ADAssessment' Get-ADUser {
            if ("$Identity" -eq 'krbtgt') {
                return [PSCustomObject]@{
                    SamAccountName                  = 'krbtgt'
                    PasswordLastSet                 = (Get-Date).AddDays(-90)
                    pwdLastSet                      = (Get-Date).AddDays(-90).ToFileTime()
                    'msDS-SupportedEncryptionTypes' = 24
                    WhenChanged                     = (Get-Date).AddDays(-90)
                }
            }
            return $null
        }
        Mock -ModuleName 'RC4-ADAssessment' Get-ADServiceAccount { $null }
        Mock -ModuleName 'RC4-ADAssessment' Test-Connection { $true }
    }

    It 'Returns a results hashtable' {
        $result = Invoke-RC4Assessment
        $result | Should -BeOfType [hashtable]
    }

    It 'Populates Domain in results' {
        $result = Invoke-RC4Assessment
        $result.Domain | Should -Be 'contoso.com'
    }

    It 'Reports the queried domain, not the caller domain, when -Server targets another forest' {
        Mock -ModuleName 'RC4-ADAssessment' Get-ADDomain -ParameterFilter { $Server -eq 'dc01.fabrikam.com' } {
            [PSCustomObject]@{ DNSRoot = 'fabrikam.com'; DistinguishedName = 'DC=fabrikam,DC=com' }
        }
        $result = Invoke-RC4Assessment -Server 'dc01.fabrikam.com'
        $result.Domain | Should -Be 'fabrikam.com'
    }

    It 'Aborts instead of reporting when the server domain cannot be resolved' {
        Mock -ModuleName 'RC4-ADAssessment' Get-ADDomain -ParameterFilter { $Server -eq 'dc01.fabrikam.com' } { throw 'unreachable' }
        { Invoke-RC4Assessment -Server 'dc01.fabrikam.com' } | Should -Throw '*Could not contact or resolve*'
    }

    It 'Aborts when -Domain names a domain that does not exist' {
        Mock -ModuleName 'RC4-ADAssessment' Get-ADDomainController -ParameterFilter { $DomainName -eq 'nope.invalid' } { throw 'no DC found' }
        Mock -ModuleName 'RC4-ADAssessment' Get-ADDomain -ParameterFilter { $Server -eq 'nope.invalid' } { throw 'server not found' }
        { Invoke-RC4Assessment -Domain 'nope.invalid' } | Should -Throw '*Could not contact or resolve*nope.invalid*'
    }

    Context 'Cross-forest: user logon domain differs from the computer domain' {
        BeforeEach {
            Mock -ModuleName 'RC4-ADAssessment' Get-LocalComputerDomainName { 'fabrikam.com' }
            Mock -ModuleName 'RC4-ADAssessment' Get-ADDomainController -ParameterFilter { $DomainName -eq 'fabrikam.com' } {
                [PSCustomObject]@{ HostName = 'dc01.fabrikam.com' }
            }
            # Without -Server the AD cmdlets would answer with the user's logon domain (contoso.com)
            Mock -ModuleName 'RC4-ADAssessment' Get-ADDomain -ParameterFilter { $Server -eq 'dc01.fabrikam.com' } {
                [PSCustomObject]@{ DNSRoot = 'fabrikam.com'; DistinguishedName = 'DC=fabrikam,DC=com' }
            }
        }

        It 'Reports the computer domain when no -Domain is given' {
            $result = Invoke-RC4Assessment
            $result.Domain | Should -Be 'fabrikam.com'
        }

        It 'Targets a DC of the computer domain for all queries' {
            $null = Invoke-RC4Assessment
            Should -Invoke -ModuleName 'RC4-ADAssessment' Get-ADDomain -ParameterFilter { $Server -eq 'dc01.fabrikam.com' } -Times 1 -Scope It
        }

        It 'Lets an explicit -Domain win over the computer domain' {
            Mock -ModuleName 'RC4-ADAssessment' Get-ADDomainController -ParameterFilter { $DomainName -eq 'contoso.com' } {
                [PSCustomObject]@{ HostName = 'dc01.contoso.com' }
            }
            Mock -ModuleName 'RC4-ADAssessment' Get-ADDomain -ParameterFilter { $Server -eq 'dc01.contoso.com' } {
                [PSCustomObject]@{ DNSRoot = 'contoso.com'; DistinguishedName = 'DC=contoso,DC=com' }
            }
            $result = Invoke-RC4Assessment -Domain 'contoso.com'
            $result.Domain | Should -Be 'contoso.com'
        }
    }

    It 'Populates OverallStatus' {
        $result = Invoke-RC4Assessment
        $result.OverallStatus | Should -BeIn @('OK', 'WARNING', 'CRITICAL')
    }

    It 'Populates DomainControllers assessment' {
        $result = Invoke-RC4Assessment
        $result.DomainControllers | Should -Not -BeNullOrEmpty
    }

    It 'Populates Accounts assessment' {
        $result = Invoke-RC4Assessment
        $result.Accounts | Should -Not -BeNullOrEmpty
    }

    It 'Skips event logs without -AnalyzeEventLogs' {
        $result = Invoke-RC4Assessment
        $result.EventLogs | Should -BeNullOrEmpty
    }

    It 'Accepts -DeepScan switch' {
        $result = Invoke-RC4Assessment -DeepScan
        $result | Should -BeOfType [hashtable]
        $result.Accounts | Should -Not -BeNullOrEmpty
    }

    Context 'RC4DefaultDisablementPhase recommendations' {
        BeforeEach {
            Mock -ModuleName 'RC4-ADAssessment' Get-KdcSvcEventAssessment { @{ TotalEvents = 0; EventCounts = @{} } }
            Mock -ModuleName 'RC4-ADAssessment' Get-AuditPolicyCheck { @{ Status = 'OK' } }
            Mock -ModuleName 'RC4-ADAssessment' Get-EventLogEncryptionAnalysis { @{ TotalEventsAnalyzed = 0; RC4Tickets = 0; DESTickets = 0; AESTickets = 0; RC4Accounts = @(); DESAccounts = @() } }
        }

        It 'Does not recommend setting the registry key when it is not set (expected on updated DCs)' {
            Mock -ModuleName 'RC4-ADAssessment' Get-KdcRegistryAssessment {
                @{
                    DefaultDomainSupportedEncTypes = @{ Status = 'NOT SET'; Value = $null }
                    RC4DefaultDisablementPhase     = @{ Status = 'NOT SET'; Value = $null }
                }
            }
            $result = Invoke-RC4Assessment -AnalyzeEventLogs
            ($result.Recommendations | Where-Object { $_.Message -like '*RC4DefaultDisablementPhase*' }) | Should -BeNullOrEmpty
            $result.KdcRegistry.RC4DefaultDisablementPhase.Status | Should -Be 'NOT SET'
        }

        It 'Recommends removing the stale key when the legacy rollback value 0 is present' {
            Mock -ModuleName 'RC4-ADAssessment' Get-KdcRegistryAssessment {
                @{
                    DefaultDomainSupportedEncTypes = @{ Status = 'NOT SET'; Value = $null }
                    RC4DefaultDisablementPhase     = @{ Status = 'WARNING'; Value = 0 }
                }
            }
            $result = Invoke-RC4Assessment -AnalyzeEventLogs
            $rec = $result.Recommendations | Where-Object { $_.Message -like '*RC4DefaultDisablementPhase = 0*' }
            $rec | Should -Not -BeNullOrEmpty
            ($rec.Fix -join "`n") | Should -Match 'Remove-ItemProperty'
        }
    }
}
