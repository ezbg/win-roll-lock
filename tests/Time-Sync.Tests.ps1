# Tests Pester 5 des fonctions pures de Time-Sync.ps1 (aucun acces reseau ni systeme).
# Lancer : Invoke-Pester -Path .\tests

BeforeAll {
    function Write-Log { param($Message, $Level) }   # stub : Common.ps1 n'est pas charge ici
    . (Join-Path $PSScriptRoot '..\src\Time-Sync.ps1')

    function New-NtpPacket {
        param([byte]$Li = 0, [byte]$Mode = 4, [byte]$Stratum = 2, [uint32]$Seconds = 0, [uint32]$Fraction = 0)
        $p = New-Object byte[] 48
        $p[0] = [byte](($Li -shl 6) -bor (4 -shl 3) -bor $Mode)
        $p[1] = $Stratum
        $s = [BitConverter]::GetBytes($Seconds);  [Array]::Reverse($s); [Array]::Copy($s, 0, $p, 40, 4)
        $f = [BitConverter]::GetBytes($Fraction); [Array]::Reverse($f); [Array]::Copy($f, 0, $p, 44, 4)
        return ,$p
    }
    # 2026-10-04 12:00:00 UTC en secondes NTP (ere 0)
    $script:NtpSecs = [uint32](([datetime]'2026-10-04T12:00:00Z').ToUniversalTime() - [datetime]::new(1900,1,1,0,0,0,[DateTimeKind]::Utc)).TotalSeconds
}

Describe 'ConvertFrom-NtpPacket' {
    It 'decode une reponse serveur valide' {
        $t = ConvertFrom-NtpPacket -Packet (New-NtpPacket -Seconds $script:NtpSecs)
        $t | Should -Be ([datetime]::new(2026,10,4,12,0,0,[DateTimeKind]::Utc))
    }
    It 'rejette un paquet trop court' {
        ConvertFrom-NtpPacket -Packet (New-Object byte[] 20) | Should -BeNullOrEmpty
    }
    It "rejette un Kiss-o'-Death (stratum 0)" {
        ConvertFrom-NtpPacket -Packet (New-NtpPacket -Stratum 0 -Seconds $script:NtpSecs) | Should -BeNullOrEmpty
    }
    It 'rejette un serveur non synchronise (LI = 3)' {
        ConvertFrom-NtpPacket -Packet (New-NtpPacket -Li 3 -Seconds $script:NtpSecs) | Should -BeNullOrEmpty
    }
    It 'rejette un mode autre que serveur' {
        ConvertFrom-NtpPacket -Packet (New-NtpPacket -Mode 3 -Seconds $script:NtpSecs) | Should -BeNullOrEmpty
    }
    It 'rejette un horodatage a zero (bug 1900 / code 0101)' {
        ConvertFrom-NtpPacket -Packet (New-NtpPacket -Seconds 0) | Should -BeNullOrEmpty
    }
    It "gere le passage de l'ere NTP 1 (apres fevrier 2036)" {
        $t = ConvertFrom-NtpPacket -Packet (New-NtpPacket -Seconds 1000)
        $t | Should -Be ([datetime]::new(2036,2,7,6,28,16,[DateTimeKind]::Utc).AddSeconds(1000))
    }
}

Describe 'Resolve-TimeDecision' {
    BeforeAll { $now = [datetime]::new(2026,10,4,12,0,0,[DateTimeKind]::Utc) }

    It 'SYNC quand une heure reseau est fournie' {
        (Resolve-TimeDecision -NetworkUtc $now -SystemUtc $now.AddYears(-30) -LastKnownUtc $now).Mode | Should -Be 'SYNC'
    }
    It 'OFFLINE_OK quand l horloge avance normalement' {
        (Resolve-TimeDecision -NetworkUtc $null -SystemUtc $now -LastKnownUtc $now.AddHours(-3)).Mode | Should -Be 'OFFLINE_OK'
    }
    It 'tolere un petit retard (< 5 min)' {
        (Resolve-TimeDecision -NetworkUtc $null -SystemUtc $now -LastKnownUtc $now.AddMinutes(4)).Mode | Should -Be 'OFFLINE_OK'
    }
    It 'FALLBACK quand l horloge recule (pile CMOS morte)' {
        (Resolve-TimeDecision -NetworkUtc $null -SystemUtc $now.AddDays(-2) -LastKnownUtc $now).Mode | Should -Be 'FALLBACK'
    }
    It 'FALLBACK sans historique et annee trop ancienne' {
        (Resolve-TimeDecision -NetworkUtc $null -SystemUtc ([datetime]::new(1601,1,1,0,0,0,[DateTimeKind]::Utc)) -LastKnownUtc $null -MinYear 2024).Mode | Should -Be 'FALLBACK'
    }
    It 'OFFLINE_OK sans historique et annee plausible' {
        (Resolve-TimeDecision -NetworkUtc $null -SystemUtc $now -LastKnownUtc $null -MinYear 2024).Mode | Should -Be 'OFFLINE_OK'
    }
}

Describe 'Get-RollingPassword' {
    BeforeAll { $d = [datetime]::new(2026,10,4) }
    It 'format ddMM' { Get-RollingPassword -LocalDate $d -Format 'ddMM' | Should -Be '0410' }
    It 'format MMdd' { Get-RollingPassword -LocalDate $d -Format 'MMdd' | Should -Be '1004' }
    It 'ajoute le prefixe' { Get-RollingPassword -LocalDate $d -Format 'ddMM' -Prefix 'x' | Should -Be 'x0410' }
    It 'ne depend pas de la culture courante' {
        $old = [Threading.Thread]::CurrentThread.CurrentCulture
        try {
            [Threading.Thread]::CurrentThread.CurrentCulture = 'ar-SA'
            Get-RollingPassword -LocalDate $d -Format 'ddMM' | Should -Be '0410'
        } finally { [Threading.Thread]::CurrentThread.CurrentCulture = $old }
    }
}
