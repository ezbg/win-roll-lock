# Security-Policy.ps1 : strategie de mot de passe locale via secedit
Set-StrictMode -Version 2.0

$script:PolicyKeys = @('MinimumPasswordAge', 'MaximumPasswordAge', 'MinimumPasswordLength', 'PasswordComplexity', 'PasswordHistorySize')

# Un export vide passait inapercu : la strategie n'etait pas modifiee, et la sauvegarde de l'originale etait vide.
function Export-SecPolicy {
    param([Parameter(Mandatory)][string]$Path)
    secedit /export /cfg $Path /areas SECURITYPOLICY /quiet | Out-Null
    $code  = $LASTEXITCODE
    $lines = @(Get-Content $Path)
    if (@($lines | Where-Object { $_ -match '^\[System Access\]' }).Count -eq 0) { throw "secedit /export failed (code $code)" }
    return $lines
}

function Get-SecPolicyValues {
    $tmp = [IO.Path]::GetTempFileName()
    try {
        $lines = Export-SecPolicy $tmp
        $res = @{}
        foreach ($k in $script:PolicyKeys) {
            $m = $lines | Select-String -Pattern "^\s*$k\s*=\s*(-?\d+)" | Select-Object -First 1
            if ($m) { $res[$k] = [int]$m.Matches[0].Groups[1].Value }
        }
        return $res
    } finally { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
}

function Set-SecPolicyValues {
    param([Parameter(Mandatory)][hashtable]$Values)
    $tmp = [IO.Path]::GetTempFileName()
    $db  = [IO.Path]::GetTempFileName()
    try {
        $c = Export-SecPolicy $tmp
        foreach ($k in $Values.Keys) {
            $line = "$k = $($Values[$k])"
            $exists = @($c | Where-Object { $_ -match "^\s*$k\s*=" }).Count -gt 0
            if ($exists) {
                $c = $c | ForEach-Object { if ($_ -match "^\s*$k\s*=") { $line } else { $_ } }
            } else {
                $c = $c | ForEach-Object { $_; if ($_ -match '^\[System Access\]') { $line } }
            }
        }
        Set-Content -Path $tmp -Value $c -Encoding Unicode
        Remove-Item $db -Force -ErrorAction SilentlyContinue
        secedit /configure /db $db /cfg $tmp /areas SECURITYPOLICY /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit /configure a echoue (code $LASTEXITCODE)" }
    } finally {
        Remove-Item $tmp, $db -Force -ErrorAction SilentlyContinue
    }
}

function Set-RollingPolicy {
    Set-SecPolicyValues @{
        PasswordComplexity    = 0
        MinimumPasswordLength = 0
        MaximumPasswordAge    = -1
        MinimumPasswordAge    = 0
        PasswordHistorySize   = 0
    }
    # Une strategie de domaine (GPO) peut reprendre la main : mieux vaut s'arreter ici que laisser
    # Windows refuser le code du jour plus tard.
    $now = Get-SecPolicyValues
    if ($now['PasswordComplexity'] -ne 0 -or $now['MinimumPasswordLength'] -ne 0) {
        throw 'Windows kept its password complexity / minimum length rules (domain policy?): the daily code would be refused.'
    }
}
