# Common.ps1 : fonctions partagees (log, etat, mot de passe, banniere)
Set-StrictMode -Version 2.0

$script:WRLRoot = 'C:\ProgramData\win-roll-lock'

function Set-WRLRoot {
    param([Parameter(Mandatory)][string]$Path)
    $script:WRLRoot = $Path
}

function Get-WRLPath {
    param([Parameter(Mandatory)][string]$Name)
    Join-Path $script:WRLRoot $Name
}

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    try {
        $p = Get-WRLPath 'log.txt'
        if ((Test-Path $p) -and ((Get-Item $p).Length -gt 512KB)) {
            Move-Item $p "$p.old" -Force
        }
        $line = '{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}' -f (Get-Date), $Level, $Message
        Add-Content -Path $p -Value $line -Encoding UTF8
    } catch { }
    Write-Verbose $Message
}

# Etat chiffre (DPAPI machine) : dernier mot de passe applique, necessaire pour
# ChangePassword(ancien, nouveau) et donc pour ne PAS casser les cles DPAPI de l'utilisateur.
function Save-State {
    param([Parameter(Mandatory)][hashtable]$State)
    Add-Type -AssemblyName System.Security
    $json  = $State | ConvertTo-Json -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    $enc   = [Security.Cryptography.ProtectedData]::Protect($bytes, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
    [IO.File]::WriteAllBytes((Get-WRLPath 'state.dat'), $enc)
}

function Read-State {
    $p = Get-WRLPath 'state.dat'
    if (-not (Test-Path $p)) { return $null }
    try {
        Add-Type -AssemblyName System.Security
        $enc   = [IO.File]::ReadAllBytes($p)
        $bytes = [Security.Cryptography.ProtectedData]::Unprotect($enc, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
        return ([Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json)
    } catch {
        Write-Log "Etat illisible: $($_.Exception.Message)" 'WARN'
        return $null
    }
}

# Verifie qu'un couple utilisateur/mot de passe local est valide.
# Retourne $true (valide), $false (refuse) ou $null (verification impossible, ex: service
# pas encore pret au demarrage). Ne JAMAIS traiter $null comme un refus : cela declencherait
# une reinitialisation admin inutile, qui detruit les cles DPAPI de l'utilisateur
# (mots de passe enregistres du navigateur, Gestionnaire d'identification, EFS...).
# NB : le warning PSScriptAnalyzer PSAvoidUsingPlainTextForPassword est volontairement
# supprime ici. PrincipalContext.ValidateCredentials() n'accepte qu'une string, pas une
# SecureString : impossible de faire autrement pour valider un mot de passe local.
# Le plaintext vit le temps de l'appel, il n'est ni logge ni persiste.
function Test-LocalCredential {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '',
        Justification = 'PrincipalContext.ValidateCredentials requires a plain string')]
    param(
        [Parameter(Mandatory)][string]$User,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Password
    )
    try {
        Add-Type -AssemblyName System.DirectoryServices.AccountManagement
        $ctx = New-Object System.DirectoryServices.AccountManagement.PrincipalContext('Machine', $env:COMPUTERNAME)
        return [bool]$ctx.ValidateCredentials($User, $Password, [System.DirectoryServices.AccountManagement.ContextOptions]::Negotiate)
    } catch {
        Write-Log "Verification du mot de passe impossible: $($_.Exception.Message)" 'WARN'
        return $null
    }
}

# Determine si un compte local a REELLEMENT un mot de passe.
# PasswordRequired seul est trompeur : il vaut $false sur un compte qui a un mot
# de passe mais dont la saisie n'est pas obligatoire a l'ouverture de session.
# Methode : tenter une auth avec mot de passe vide.
#   - reussit         => pas de mot de passe
#   - echoue (False)  => mot de passe present
#   - exception       => pas de mot de passe (comportement Windows avec Negotiate)
function Test-AccountHasPassword {
    param([Parameter(Mandatory)][string]$Name)
    try {
        Add-Type -AssemblyName System.DirectoryServices.AccountManagement
        $ctx = New-Object System.DirectoryServices.AccountManagement.PrincipalContext('Machine', $env:COMPUTERNAME)
        try {
            $emptyOk = [bool]$ctx.ValidateCredentials($Name, '', [System.DirectoryServices.AccountManagement.ContextOptions]::Negotiate)
            return (-not $emptyOk)
        } catch {
            # Auth vide refusee par exception : compte sans mot de passe.
            $lu = Get-LocalUser -Name $Name -ErrorAction SilentlyContinue
            return [bool]($lu -and $lu.PasswordRequired)
        }
    } catch {
        return $false
    }
}

# Retourne 'CHANGE' (avec ancien mot de passe, DPAPI preserve) ou 'RESET' (reinitialisation admin).
function Set-AccountPassword {
    param(
        [Parameter(Mandatory)][string]$User,
        [Parameter(Mandatory)][AllowEmptyString()][string]$New,
        [AllowNull()][string]$Old
    )
    # Ancien mot de passe vide = compte sans mot de passe : ChangePassword est
    # impossible (Windows refuse une chaine vide), on va directement en RESET.
    if ($null -ne $Old -and $Old -ne '') {
        try {
            $u = [ADSI]"WinNT://$env:COMPUTERNAME/$User,user"
            $u.ChangePassword($Old, $New)
            return 'CHANGE'
        } catch {
            Write-Log "ChangePassword a echoue ($($_.Exception.Message)), bascule sur reinitialisation" 'WARN'
        }
    }
    if ($New -eq '') { $secure = New-Object System.Security.SecureString }
    else { $secure = ConvertTo-SecureString $New -AsPlainText -Force }
    Set-LocalUser -Name $User -Password $secure
    return 'RESET'
}

# Applique le mot de passe cible si besoin et ne memorise l'etat QUE s'il est verifie.
# Avant : l'etat etait sauve meme quand la verification echouait, donc le script croyait le
# mot de passe a jour pour toujours alors que Windows avait encore l'ancien.
function Invoke-PasswordApply {
    param(
        [Parameter(Mandatory)][string]$User,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Target,
        [string]$Mode = ''
    )
    $state = Read-State
    $old = $null
    if ($state -and ($state.User -eq $User)) {
        if ($state.Password -eq $Target) {
            # L'etat dit "a jour" : on le verifie quand meme (mot de passe change a la main,
            # restauration systeme, etat copie d'une autre machine...).
            $v = Test-LocalCredential -User $User -Password $Target
            if ($v -ne $false) { return [pscustomobject]@{ Changed = $false; Method = 'NONE'; Verified = $v } }
            Write-Log "L'etat dit a jour mais '$User' refuse le code attendu (change en dehors de win-roll-lock ?) : reinitialisation" 'WARN'
        } else {
            $old = [string]$state.Password
        }
    }
    $how = Set-AccountPassword -User $User -New $Target -Old $old
    $ok  = Test-LocalCredential -User $User -Password $Target
    if ($ok -eq $false -and $how -eq 'CHANGE') {
        # ChangePassword n'a pas leve d'erreur : on laisse a Windows le temps de propager avant de conclure.
        Start-Sleep -Seconds 2
        $ok = Test-LocalCredential -User $User -Password $Target
        if ($ok -eq $false) {
            Write-Log 'Verification KO apres ChangePassword, reinitialisation' 'WARN'
            $how = Set-AccountPassword -User $User -New $Target -Old $null
            $ok  = Test-LocalCredential -User $User -Password $Target
        }
    }
    if ($ok -ne $false) {
        Save-State @{ User = $User; Password = $Target; Mode = $Mode; Updated = (Get-Date).ToString('o') }
    } else {
        Write-Log "Mot de passe NON verifie apres $how : etat non sauvegarde, nouvel essai au prochain passage" 'ERROR'
    }
    return [pscustomobject]@{ Changed = $true; Method = $how; Verified = $ok }
}

# Noms des administrateurs locaux. Get-LocalGroupMember plante ("Failed to compare two
# elements in the array") quand le groupe contient un SID orphelin ou Azure AD, frequent sur
# les PC portables : repli sur ADSI. Le nom du groupe est resolu via son SID (localise : "Administrateurs").
function Get-LocalAdminNames {
    try {
        return @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { ($_.Name -split '\\')[-1] })
    } catch {
        $grp = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
        $g = [ADSI]"WinNT://$env:COMPUTERNAME/$grp,group"
        return @($g.Invoke('Members') | ForEach-Object {
            try { $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) } catch { }
        } | Where-Object { $_ })
    }
}

# Banniere avant ecran de connexion. Ne contient jamais le mot de passe.
function Set-LogonBanner {
    param([string]$Text)
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    if ($Text) {
        Set-ItemProperty -Path $k -Name 'legalnoticecaption' -Value 'win-roll-lock'
        Set-ItemProperty -Path $k -Name 'legalnoticetext' -Value $Text
    } else {
        $cap = try { Get-ItemPropertyValue -Path $k -Name 'legalnoticecaption' } catch { $null }
        if ($cap -eq 'win-roll-lock') {
            Remove-ItemProperty -Path $k -Name 'legalnoticecaption' -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $k -Name 'legalnoticetext' -ErrorAction SilentlyContinue
        }
    }
}