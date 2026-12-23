# Update-RollingPass.ps1 : coeur du systeme (heure fiable, decision, mot de passe, banniere)
#
# Ordre des operations (important pour le reveil / demarrage) :
#   1. Decision LOCALE (horloge + dernier instant valide), sans reseau.
#      Si l'horloge est coherente, le code du jour est applique TOUT DE SUITE : l'ecran de
#      connexion est deja affiche au reveil, il ne doit pas attendre les timeouts NTP / HTTP.
#   2. Verification RESEAU (sauf cache < 30 min). Toujours tentee si l'horloge locale est douteuse.
#   3. Decision finale, recalage de l'horloge si besoin, code definitif, banniere.
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$NoNetwork,
    [string]$Root
)

$ErrorActionPreference = 'Stop'
if (-not $Root) { $Root = Split-Path $PSScriptRoot -Parent }

. (Join-Path $PSScriptRoot 'Common.ps1')
. (Join-Path $PSScriptRoot 'Time-Sync.ps1')
Set-WRLRoot $Root

function Read-UtcFile {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return $null }
    try {
        $raw = (Get-Content $Path -Raw -Encoding UTF8).Trim()
        return [datetime]::Parse($raw, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
    } catch {
        Write-Log "$(Split-Path $Path -Leaf) illisible: $($_.Exception.Message)" 'WARN'
        return $null
    }
}

function Get-TargetPassword {
    param($Decision, $Cfg)
    if ($Decision.Mode -eq 'FALLBACK') { return [string]$Cfg.MasterCode }
    $localNow = [TimeZoneInfo]::ConvertTimeFromUtc($Decision.Utc, [TimeZoneInfo]::Local)
    return (Get-RollingPassword -LocalDate $localNow -Format ([string]$Cfg.Format) -Prefix ([string]$Cfg.Prefix))
}

$lock = $null
try {
    # L'apercu (DryRun) ne modifie rien : pas de verrou.
    if (-not $DryRun) {
        $lock = Enter-WRLLock -TimeoutMs 90000
        if (-not $lock) { Write-Log 'Verrou non obtenu, abandon' 'WARN'; exit 2 }
    }

    $cfg     = Get-Content (Get-WRLPath 'config.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $minYear = [int]$cfg.MinYear
    $lastPath     = Get-WRLPath 'last_known_time.txt'
    $lastSyncPath = Get-WRLPath 'last_sync.txt'
    $lastKnown = Read-UtcFile $lastPath
    $lastSync  = Read-UtcFile $lastSyncPath

    # ------------------------------------------------------------
    # 1. Decision locale
    # ------------------------------------------------------------
    $sysUtc = [datetime]::UtcNow
    $local  = Resolve-TimeDecision -NetworkUtc $null -SystemUtc $sysUtc -LastKnownUtc $lastKnown -MinYear $minYear

    $syncAgeMin = $null
    if ($lastSync) { $syncAgeMin = ($sysUtc - $lastSync).TotalMinutes }
    $cacheFresh = ($null -ne $syncAgeMin) -and ($syncAgeMin -ge 0) -and ($syncAgeMin -lt 30)
    if ($cacheFresh -and $local.Mode -eq 'OFFLINE_OK') {
        $local = [pscustomobject]@{ Mode = 'CACHED'; Utc = $local.Utc; Reason = 'Cache reseau recent (<30 min)' }
    }

    if ($local.Mode -ne 'FALLBACK' -and -not $DryRun) {
        $r = Invoke-PasswordApply -User ([string]$cfg.User) -Target (Get-TargetPassword $local $cfg) -Mode $local.Mode
        if ($r.Changed) { Write-Log "Mode $($local.Mode) (local, avant reseau): methode $($r.Method), verifie=$($r.Verified)" }
    }

    # ------------------------------------------------------------
    # 2. Verification reseau
    # ------------------------------------------------------------
    $net = $null
    $networkTried = $false
    if (-not $NoNetwork -and ($local.Mode -eq 'FALLBACK' -or -not $cacheFresh)) {
        $networkTried = $true
        $sysUtc = [datetime]::UtcNow   # apres l'application locale, qui peut avoir pris plusieurs secondes
        $net = Get-NetworkTimeUtc -NtpServers @($cfg.NtpServers) -SystemUtc $sysUtc -MinYear $minYear
        $elapsed = [Diagnostics.Stopwatch]::StartNew()
    } elseif ($cacheFresh) {
        Write-Log 'Sync reseau ignoree (cache recent < 30 min)'
    }

    # ------------------------------------------------------------
    # 3. Decision finale
    # ------------------------------------------------------------
    $d = $local
    if ($net) {
        # Temps ecoule depuis la reponse, mesure au chronometre : l'horloge peut bouger entre-temps.
        $netNow = $net.Utc.Add($elapsed.Elapsed)
        $d = Resolve-TimeDecision -NetworkUtc $netNow -SystemUtc ([datetime]::UtcNow) -LastKnownUtc $lastKnown -MinYear $minYear
        $d | Add-Member -NotePropertyName Reason -NotePropertyValue "Heure reseau confirmee ($($net.Confirmed))" -Force

        # Recalage de l'horloge Windows si ecart important (heure confirmee, donc sure)
        # Deux passages : SetLocalTime convertit avec le decalage ete / hiver de l'ANCIENNE date, donc une
        # horloge repartie en janvier alors qu'on est en juillet reste fausse d'une heure apres le premier.
        for ($i = 0; $i -lt 2 -and -not $DryRun; $i++) {
            $netNow = $net.Utc.Add($elapsed.Elapsed)
            $drift  = ([datetime]::UtcNow - $netNow).TotalSeconds
            if ([math]::Abs($drift) -le 120) { break }
            try {
                Set-Date -Date ([TimeZoneInfo]::ConvertTimeFromUtc($netNow, [TimeZoneInfo]::Local)) | Out-Null
                Write-Log ("Horloge Windows recalee de {0:N0} s via {1}" -f (-$drift), $net.Source)
            } catch { Write-Log "Set-Date a echoue: $($_.Exception.Message)" 'WARN'; break }
        }

        # Le cache ne vaut que si l'horloge locale est bonne maintenant : sinon les passages suivants
        # calculeraient le code pendant 30 min avec une horloge fausse, sans revoir le reseau.
        if (-not $DryRun -and [math]::Abs(([datetime]::UtcNow - $net.Utc.Add($elapsed.Elapsed)).TotalSeconds) -le 120) {
            $lastSync = [datetime]::UtcNow
            Set-Content -Path $lastSyncPath -Value $lastSync.ToString('o') -Encoding ASCII
        }
    }

    # Sans reseau, l'heure retenue datait du debut du passage : apres plusieurs secondes de timeouts,
    # minuit peut etre passe entre-temps.
    if (-not $net -and $d.Mode -ne 'FALLBACK') { $d.Utc = [datetime]::UtcNow }

    $target = Get-TargetPassword $d $cfg

    # Banniere : jamais en SYNC / CACHED. Hors ligne, seulement si l'heure n'a pas ete
    # confirmee par le reseau depuis plus de 24 h (sinon c'est juste une coupure Wi-Fi).
    $banner = $null
    if ([bool]$cfg.Banner) {
        if ($d.Mode -eq 'FALLBACK') {
            $banner = 'Clock error (CMOS?) and no network: use the MasterCode.'
        } elseif ($d.Mode -eq 'OFFLINE_OK') {
            $neverOrOld = ($null -eq $lastSync) -or (([datetime]::UtcNow - $lastSync).TotalHours -gt 24)
            if ($neverOrOld) {
                $since = if ($lastSync) { $lastSync.ToLocalTime().ToString('yyyy-MM-dd HH:mm') } else { 'never' }
                $banner = "Offline: date not verified by the network since $since."
            }
        }
    }

    if ($DryRun) {
        [pscustomobject]@{
            Mode           = $d.Mode
            Reason         = $d.Reason
            Source         = $(if ($net) { $net.Source } elseif ($cacheFresh -and -not $networkTried) { 'cache' } else { 'aucune' })
            TargetPassword = $target
            Banniere       = $banner
        }
        return
    }

    # Journal du dernier instant valide (jamais ecrit en mode FALLBACK)
    if ($d.Mode -eq 'SYNC' -or ($d.Mode -ne 'FALLBACK' -and ($null -eq $lastKnown -or $d.Utc -gt $lastKnown))) {
        Set-Content -Path $lastPath -Value $d.Utc.ToString('o') -Encoding ASCII
    }

    $r = Invoke-PasswordApply -User ([string]$cfg.User) -Target $target -Mode $d.Mode
    if ($r.Changed) {
        $lvl = if ($r.Verified -eq $false) { 'ERROR' } else { 'INFO' }
        Write-Log "Mode $($d.Mode) ($($d.Reason)), methode $($r.Method), verifie=$($r.Verified)" $lvl
    } else {
        Write-Log "Mode $($d.Mode): mot de passe deja a jour"
    }

    Set-LogonBanner -Text $banner
    exit 0
}
catch {
    Write-Log "ERREUR: $($_.Exception.Message)" 'ERROR'
    exit 1
}
finally {
    if ($lock) { $lock.Dispose() }
}
