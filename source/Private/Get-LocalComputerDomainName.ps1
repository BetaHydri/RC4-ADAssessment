function Get-LocalComputerDomainName {
    <#
    .SYNOPSIS
        Returns the DNS name of the domain the local computer is a member of.

    .DESCRIPTION
        Determines the domain of the computer running the assessment, independent of the
        identity of the logged-on user. This matters in cross-forest scenarios (e.g. an
        admin forest account running the tool on a server in a trusted forest), where the
        Active Directory cmdlets would otherwise default to the user's logon domain.
        Returns $null when the computer is not domain-joined or the domain cannot be determined.

    .EXAMPLE
        $domain = Get-LocalComputerDomainName
        if ($domain) { "Computer domain: $domain" }
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    try {
        return [string][System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain().Name
    }
    catch {
        Write-Verbose "GetComputerDomain failed: $($_.Exception.Message)"
    }

    try {
        $computerSystem = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        if ($computerSystem.PartOfDomain -and $computerSystem.Domain) {
            return [string]$computerSystem.Domain
        }
    }
    catch {
        Write-Verbose "Win32_ComputerSystem query failed: $($_.Exception.Message)"
    }

    return $null
}
