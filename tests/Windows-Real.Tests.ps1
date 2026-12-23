# Fonctions sensibles sur un VRAI Windows (droits NTFS, DPAPI, verrou, mot de passe d'un compte temporaire).
# Reserve a la CI : cree puis supprime un compte local. Ailleurs, tout est ignore.
BeforeDiscovery { $script:ci = ($env:GITHUB_ACTIONS -eq 'true') -and ($env:OS -eq 'Windows_NT') }

Describe 'Vrai Windows' -Skip:(-not $ci) {
    BeforeAll {
        . (Join-Path $PSScriptRoot '..\src\Common.ps1')
        $base = Join-Path $env:ProgramData ('wrl-ci-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $base | Out-Null
        $root = Join-Path $base 'win-roll-lock'
        $user = 'wrlci'
        $p1 = 'Aa1!' + [guid]::NewGuid().ToString('N').Substring(0, 10)
        $p2 = 'Bb2!' + [guid]::NewGuid().ToString('N').Substring(0, 10)
        New-LocalUser -Name $user -Password (ConvertTo-SecureString $p1 -AsPlainText -Force) | Out-Null
        function Get-Sddl { (Get-Acl -LiteralPath $root).Sddl }
    }
    AfterAll {
        Remove-LocalUser -Name $user -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'cree un dossier reserve a SYSTEM et aux administrateurs' {
        $f = Resolve-WRLFolder -Path $root
        $f.Trusted | Should -BeTrue
        Test-WRLSddl -Sddl (Get-Sddl) | Should -BeTrue
        Set-WRLRoot $root
    }
    It 'repare sur place les droits ajoutes par "Continuer" dans l Explorateur, sans perdre de fichier' {
        Write-WRLFile -Path (Join-Path $root 'config.json') -Bytes ([Text.Encoding]::UTF8.GetBytes('{}'))
        & icacls $root /grant "*$(Get-WRLCurrentSid):(OI)(CI)F" /Q | Out-Null
        Test-WRLSddl -Sddl (Get-Sddl) | Should -BeFalse
        (Resolve-WRLFolder -Path $root).Trusted | Should -BeTrue
        Test-WRLSddl -Sddl (Get-Sddl) | Should -BeTrue
        Join-Path $root 'config.json' | Should -Exist
    }
    It 'refuse un dossier modifiable par un compte standard, sans y toucher' {
        & icacls $root /grant "${user}:(OI)(CI)M" /Q | Out-Null
        $before = Get-Sddl
        $f = Resolve-WRLFolder -Path $root
        $f.Trusted | Should -BeFalse
        Get-Sddl | Should -Be $before
        Test-WRLSddl -Sddl (Get-Acl -LiteralPath $f.Work).Sddl | Should -BeTrue
        Remove-Item -LiteralPath $f.Work -Recurse -Force
        & icacls $root /remove $user /Q | Out-Null
        (Resolve-WRLFolder -Path $root).Trusted | Should -BeTrue
    }
    It 'ecrit, remplace et relit l etat chiffre' {
        Save-State @{ User = $user; Password = 'un'; Mode = 'SYNC' }
        Save-State @{ User = $user; Password = 'deux'; Mode = 'SYNC' }
        (Read-State).Password | Should -Be 'deux'
        [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes((Join-Path $root 'state.dat'))) | Should -Not -Match 'deux'
    }
    It 'relit un nom accentue' {
        $name = 'H' + [char]0xE9 + 'l' + [char]0xE8 + 'ne'
        $p = Join-Path $root 'created_accounts.json'
        Write-WRLList -Path $p -Items @($name, 'Bob')
        @(Read-WRLList $p) | Should -Be @($name, 'Bob')
    }
    It 'un seul passage a la fois' {
        $a = Enter-WRLLock -TimeoutMs 500
        $a | Should -Not -BeNullOrEmpty
        Enter-WRLLock -TimeoutMs 500 | Should -BeNullOrEmpty
        $a.Dispose()
        $b = Enter-WRLLock -TimeoutMs 500
        $b | Should -Not -BeNullOrEmpty
        $b.Dispose()
    }
    It 'change le mot de passe avec l ancien, sans reinitialisation' {
        Save-State @{ User = $user; Password = $p1; Mode = 'SYNC' }
        $r = Invoke-PasswordApply -User $user -Target $p2 -Mode 'SYNC'
        $r.Method | Should -Be 'CHANGE' -Because ((Get-Content (Join-Path $root 'log.txt') -Encoding UTF8 -ErrorAction SilentlyContinue) -join ' // ')
        $r.Verified | Should -BeTrue
        Test-LocalCredential -User $user -Password $p2 | Should -BeTrue
        Test-LocalCredential -User $user -Password $p1 | Should -BeFalse
        (Read-State).Password | Should -Be $p2
    }
    It 'reprend apres une coupure entre le changement et la sauvegarde' {
        Save-State @{ User = $user; Password = 'ancien-code'; Pending = $p2; Mode = 'SYNC' }
        $r = Invoke-PasswordApply -User $user -Target $p1 -Mode 'SYNC'
        $r.Method | Should -Be 'CHANGE' -Because ((Get-Content (Join-Path $root 'log.txt') -Encoding UTF8 -ErrorAction SilentlyContinue) -join ' // ')
        Test-LocalCredential -User $user -Password $p1 | Should -BeTrue
    }
    It 'DIAG' {
        Add-Type -Namespace WRL -Name N -MemberDefinition '[DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool LogonUserW(string u, string d, string p, int t, int v, out IntPtr h); [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);'
        function L($p, $t) { $h = [IntPtr]::Zero; $ok = [WRL.N]::LogonUserW($user, '.', $p, $t, 0, [ref]$h); $e = [Runtime.InteropServices.Marshal]::GetLastWin32Error(); if ($ok) { [void][WRL.N]::CloseHandle($h); 'ok' } else { "err$e" } }
        $child = { param($p) $src = (Resolve-Path (Join-Path $PSScriptRoot '..\src\Common.ps1')).Path; & powershell -NoProfile -Command ". '$src'; Test-LocalCredential -User '$user' -Password '$p'" }
        $a = 'Cc3!' + [guid]::NewGuid().ToString('N').Substring(0, 10); $b = 'Dd4!' + [guid]::NewGuid().ToString('N').Substring(0, 10)
        Set-LocalUser -Name $user -Password (ConvertTo-SecureString $a -AsPlainText -Force)
        $o = @("lock=$(Test-AccountLocked -User $user)")
        foreach ($s in @(@('a bon', $a), @('b faux', $b))) { $w = [Diagnostics.Stopwatch]::StartNew(); $r = Test-LocalCredential -User $user -Password $s[1]; $o += "$($s[0]) VC=$r $($w.ElapsedMilliseconds)ms net=$(L $s[1] 3) inter=$(L $s[1] 2)" }
        Set-LocalUser -Name $user -Password (ConvertTo-SecureString $b -AsPlainText -Force)
        foreach ($s in @(@('b bon', $b), @('a faux', $a))) { $w = [Diagnostics.Stopwatch]::StartNew(); $r = Test-LocalCredential -User $user -Password $s[1]; $o += "$($s[0]) VC=$r $($w.ElapsedMilliseconds)ms enfant=$(& $child $s[1]) net=$(L $s[1] 3) inter=$(L $s[1] 2)" }
        Start-Sleep 15
        $o += "b bon apres 15s VC=$(Test-LocalCredential -User $user -Password $b) a faux VC=$(Test-LocalCredential -User $user -Password $a) lock=$(Test-AccountLocked -User $user)"
        $o += (net accounts | Out-String) -replace '\s+', ' '
        $o | ForEach-Object { Write-Host "DIAG $_" }
    }
}
