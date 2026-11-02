InModuleScope 'RC4-ADAssessment' {
    Describe 'Get-LocalComputerDomainName' {
        It 'Does not throw' {
            { Get-LocalComputerDomainName } | Should -Not -Throw
        }

        It 'Returns either $null or a non-empty domain name string' {
            $result = Get-LocalComputerDomainName
            if ($null -ne $result) {
                $result | Should -BeOfType [string]
                $result | Should -Not -BeNullOrEmpty
            }
            else {
                $result | Should -BeNullOrEmpty
            }
        }
    }
}
