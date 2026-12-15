# Time-Sync.ps1 : heure reseau + decision de confiance (fonctions pures testables)
Set-StrictMode -Version 2.0

# Decode une reponse NTP (RFC 4330). Retourne $null si le paquet n'est pas une heure exploitable :
#   - LI = 3 (serveur non synchronise), mode <> 4 (pas une reponse serveur)
#   - stratum 0 ("Kiss-o'-Death" : refus / rate limit) ou > 15
#   - horodatage a zero
# Sans ces controles, un refus du serveur donnait 1900-01-01 => mot de passe 0101 et horloge remise en 1900.
function ConvertFrom-NtpPacket {
    param([byte[]]$Packet)
    if (-not $Packet -or $Packet.Length -lt 48) { return $null }
    $li      = ($Packet[0] -shr 6) -band 3
    $mode    = $Packet[0] -band 7
    $stratum = $Packet[1]
    if ($li -eq 3 -or $mode -ne 4 -or $stratum -lt 1 -or $stratum -gt 15) { return $null }
    $secs = [BitConverter]::ToUInt32(@($Packet[43], $Packet[42], $Packet[41], $Packet[40]), 0)
    $frac = [BitConverter]::ToUInt32(@($Packet[47], $Packet[46], $Packet[45], $Packet[44]), 0)
    if ($secs -eq 0) { return $null }
    # Ere NTP : le compteur 32 bits deborde le 7 fevrier 2036. Bit de poids fort a 0 => ere 1.
    if ($secs -ge 2147483648) { $epoch = New-Object DateTime 1900, 1, 1, 0, 0, 0, ([DateTimeKind]::Utc) }
    else                      { $epoch = New-Object DateTime 2036, 2, 7, 6, 28, 16, ([DateTimeKind]::Utc) }
    $ms = ([double]$secs * 1000.0) + ([double]$frac * 1000.0 / 4294967296.0)
    return $epoch.AddMilliseconds($ms)
}

function Get-NtpTime {
    param([string]$Server = 'pool.ntp.org', [int]$TimeoutMs = 2000)
    $udp = $null
    try {
        $data = New-Object byte[] 48
        $data[0] = 0x1B
        $udp = New-Object System.Net.Sockets.UdpClient
        $udp.Client.ReceiveTimeout = $TimeoutMs
        $udp.Client.SendTimeout    = $TimeoutMs
        $udp.Connect($Server, 123)
        [void]$udp.Send($data, 48)
        $ep   = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $resp = $udp.Receive([ref]$ep)
        return (ConvertFrom-NtpPacket -Packet $resp)
    } catch {
        return $null
    } finally {
        if ($udp) { $udp.Close() }
    }
}

# Lecture de l'en-tete HTTP Date. La validation du certificat est ignoree pour cette seule
# lecture, car avec une pile CMOS morte la date systeme fausse invalide tous les certificats.
function Get-HttpTime {
    param([string[]]$Urls = @('https://1.1.1.1', 'https://www.microsoft.com'), [int]$TimeoutMs = 2000)

    if (-not ('WRLTrust' -as [type])) {
        Add-Type -TypeDefinition @"
using System.Net.Security;
public static class WRLTrust {
    public static RemoteCertificateValidationCallback Callback = delegate { return true; };
}
"@
    }

    $previous = [System.Net.ServicePointManager]::ServerCertificateValidationCallback
    try {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = [WRLTrust]::Callback
        foreach ($u in $Urls) {
            $resp = $null
            try {
                $req = [System.Net.HttpWebRequest]::Create($u)
                $req.Method = 'HEAD'
                $req.Timeout = $TimeoutMs
                $req.AllowAutoRedirect = $false
                try { $resp = $req.GetResponse() }
                catch [System.Net.WebException] { $resp = $_.Exception.Response }
                if ($resp) {
                    $h = $resp.Headers['Date']
                    if ($h) {
                        $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
                        $t = [datetime]::Parse($h, [System.Globalization.CultureInfo]::InvariantCulture, $styles)
                        return [pscustomobject]@{ Utc = $t; Url = $u }
                    }
                }
            } catch { } finally { if ($resp) { $resp.Close() } }
        }
        return $null
    } finally {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $previous
    }
}

# Niveau 1 : reseau. Retourne @{ Utc; Source; Confirmed } ou $null.
# Une heure reseau n'est acceptee que si elle est CONFIRMEE :
#   - soit elle colle a l'horloge locale (ecart <= TrustSeconds) : rien a corriger, 1 source suffit ;
#   - soit deux sources independantes sont d'accord (ecart <= AgreeSeconds).
# NTP n'est pas authentifie et le fallback HTTP ignore le certificat : sans cette double
# confirmation, un seul serveur faux (ou un reseau piege) pouvait deplacer l'horloge Windows.
function Get-NetworkTimeUtc {
    param(
        [string[]]$NtpServers = @('pool.ntp.org', 'time.cloudflare.com', 'time.windows.com'),
        [string[]]$HttpUrls   = @('https://1.1.1.1', 'https://www.microsoft.com'),
        [int]$TimeoutMs       = 2000,
        [datetime]$SystemUtc  = ([datetime]::UtcNow),
        [int]$MinYear         = 2000,
        [int]$TrustSeconds    = 120,
        [int]$AgreeSeconds    = 60
    )
    if (-not [System.Net.NetworkInformation.NetworkInterface]::GetIsNetworkAvailable()) { return $null }
    $candidates = @($NtpServers | Where-Object { $_ } | ForEach-Object { "NTP:$_" }) + @($HttpUrls | Where-Object { $_ } | ForEach-Object { "HTTP:$_" })
    $samples = New-Object System.Collections.ArrayList
    foreach ($c in $candidates) {
        $t = $null
        if ($c.StartsWith('NTP:')) { $t = Get-NtpTime -Server $c.Substring(4) -TimeoutMs $TimeoutMs }
        else { $h = Get-HttpTime -Urls @($c.Substring(5)) -TimeoutMs $TimeoutMs; if ($h) { $t = $h.Utc } }
        if ($null -eq $t) { continue }
        $t = [datetime]$t
        if ($t.Year -lt $MinYear) { Write-Log "Heure rejetee ($c) : $($t.ToString('o')) avant $MinYear" 'WARN'; continue }
        if ([math]::Abs(($t - $SystemUtc).TotalSeconds) -le $TrustSeconds) {
            return [pscustomobject]@{ Utc = $t; Source = $c; Confirmed = 'horloge locale' }
        }
        foreach ($s in $samples) {
            if ([math]::Abs(($t - $s.Utc).TotalSeconds) -le $AgreeSeconds) {
                return [pscustomobject]@{ Utc = $t; Source = "$($s.Source) + $c"; Confirmed = '2 sources' }
            }
        }
        [void]$samples.Add([pscustomobject]@{ Utc = $t; Source = $c })
    }
    if ($samples.Count -gt 0) {
        Write-Log ("Heure reseau non confirmee (une seule source ou sources en desaccord) : " + (($samples | ForEach-Object { "$($_.Source)=$($_.Utc.ToString('o'))" }) -join ', ')) 'WARN'
    }
    return $null
}

# Niveaux 2 et 3 : decision pure (aucun acces systeme, donc testable).
# Modes : SYNC (heure reseau), OFFLINE_OK (horloge locale coherente), FALLBACK (horloge corrompue).
function Resolve-TimeDecision {
    param(
        $NetworkUtc,
        [Parameter(Mandatory)][datetime]$SystemUtc,
        $LastKnownUtc,
        [int]$MinYear = 2000,
        [int]$ToleranceMinutes = 5
    )
    if ($null -ne $NetworkUtc) {
        return [pscustomobject]@{ Mode = 'SYNC'; Utc = ([datetime]$NetworkUtc); Reason = 'Heure reseau obtenue' }
    }
    if ($null -ne $LastKnownUtc) {
        if ($SystemUtc -lt ([datetime]$LastKnownUtc).AddMinutes(-$ToleranceMinutes)) {
            return [pscustomobject]@{ Mode = 'FALLBACK'; Utc = $SystemUtc; Reason = 'Horloge en retard sur le dernier instant valide' }
        }
    } elseif ($SystemUtc.Year -lt $MinYear) {
        return [pscustomobject]@{ Mode = 'FALLBACK'; Utc = $SystemUtc; Reason = "Aucun historique et annee < $MinYear" }
    }
    return [pscustomobject]@{ Mode = 'OFFLINE_OK'; Utc = $SystemUtc; Reason = 'Hors ligne, horloge coherente' }
}

function Get-RollingPassword {
    param([Parameter(Mandatory)][datetime]$LocalDate, [string]$Format = 'ddMM', [string]$Prefix = '')
    return $Prefix + $LocalDate.ToString($Format, [System.Globalization.CultureInfo]::InvariantCulture)
}
