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

# Ecriture atomique : fichier temporaire vide sur le disque, puis remplacement. Une coupure de courant
# pendant un WriteAllBytes direct laissait un state.dat tronque, donc un ancien mot de passe perdu et
# une reinitialisation admin au passage suivant.
function Write-WRLFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][byte[]]$Bytes
    )
    $tmp = "$Path.tmp"
    $fs = New-Object System.IO.FileStream($tmp, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $fs.Write($Bytes, 0, $Bytes.Length)
        $fs.Flush($true)
    } finally { $fs.Dispose() }
    # [NullString]::Value : un $null PowerShell serait converti en chaine vide, refusee par File.Replace.
    if ([IO.File]::Exists($Path)) { [IO.File]::Replace($tmp, $Path, [NullString]::Value) }
    else { [IO.File]::Move($tmp, $Path) }
}

# Verrou entre instances : fichier ouvert en exclusif dans le dossier protege. Remplace le mutex
# Global\win-roll-lock, que n'importe quel utilisateur standard pouvait creer et garder (plus aucune
# rotation), et qu'un admin ne pouvait pas toujours ouvrir quand SYSTEM l'avait cree.
# Libere par Windows meme si le processus est tue. Retourne $null si le delai est depasse.
function Enter-WRLLock {
    param([int]$TimeoutMs = 90000)
    $path = Get-WRLPath 'run.lock'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        try { return [IO.File]::Open($path, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) }
        catch {
            if ($sw.ElapsedMilliseconds -ge $TimeoutMs) { return $null }
            Start-Sleep -Milliseconds 200
        }
    }
}

# Vrai si la SDDL n'autorise que SYSTEM et les administrateurs : heritage coupe, aucun autre compte
# dans les ACE, proprietaire SYSTEM / Administrateurs (ou le compte admin passe en parametre).
# Le proprietaire compte : il peut toujours reecrire les droits de son dossier.
function Test-WRLSddl {
    param([Parameter(Mandatory)][string]$Sddl, [string]$AllowedOwnerSid = '')
    if ($Sddl -cnotmatch '^O:(?<owner>BA|SY|LA|S-1-[0-9-]+)(G:[^:]*?)?D:(?<flags>[A-Z]*)(?<aces>(\([^)]*\))+)') { return $false }
    $owner = $Matches['owner']; $flags = $Matches['flags']; $aces = $Matches['aces']
    if ($owner -notin @('BA', 'SY', 'LA', 'S-1-5-32-544', 'S-1-5-18') -and -not ($AllowedOwnerSid -and $owner -eq $AllowedOwnerSid)) { return $false }
    if ($flags -cnotmatch 'P') { return $false }
    foreach ($m in [regex]::Matches($aces, '\(([^)]*)\)')) {
        $sid = $m.Groups[1].Value.Split(';')[5]
        if ($sid -notin @('BA', 'SY', 'S-1-5-32-544', 'S-1-5-18')) { return $false }
    }
    return $true
}

$script:WRLNames = @('config.json', 'state.dat', 'last_known_time.txt', 'last_sync.txt', 'created_accounts.json',
    'policy_original.json', 'log.txt', 'log.txt.old', 'run.lock', 'src', 'staging')

# Cree (ou controle) le dossier d'installation AVANT d'y ecrire quoi que ce soit. SYSTEM execute les
# scripts de ce dossier : un utilisateur standard ne doit jamais pouvoir y ecrire, or C:\ProgramData
# laisse tout le monde creer des dossiers et des fichiers. Avant, les droits n'etaient poses qu'apres
# la copie, et un dossier prepare a l'avance par un autre compte restait sa propriete.
function Initialize-WRLFolder {
    param([Parameter(Mandatory)][string]$Path)
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if (-not $item.PSIsContainer) { throw "$Path exists and is not a folder." }
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$Path is a link to another folder: refused. Delete it, then run the installer again." }
        $foreign = @(Get-ChildItem -LiteralPath $Path -Force | Where-Object { $script:WRLNames -notcontains ($_.Name -replace '\.tmp$', '') })
        if ($foreign.Count -gt 0) { throw "$Path contains files that do not belong to win-roll-lock ($($foreign[0].Name)). Nothing was changed." }
        if (-not (Test-WRLSddl -Sddl (Get-Acl -LiteralPath $Path).Sddl -AllowedOwnerSid (Get-WRLCurrentSid))) {
            $aside = '{0}.untrusted-{1}' -f $Path, (Get-Date).ToString('yyyyMMdd-HHmmss', [Globalization.CultureInfo]::InvariantCulture)
            Move-Item -LiteralPath $Path -Destination $aside
            Write-Host "  Folder with unsafe permissions moved to $aside (not reused)." -ForegroundColor Yellow
        }
    }
    New-WRLSecureFolder -Path $Path
}

function Get-WRLCurrentSid { [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }

function New-WRLSecureFolder {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        # Droits poses a la creation : aucune fenetre pendant laquelle le dossier est ouvert a tous.
        $sec = New-Object System.Security.AccessControl.DirectorySecurity
        $sec.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)', [Security.AccessControl.AccessControlSections]::Access)
        [void][IO.Directory]::CreateDirectory($Path, $sec)
    }
    # Le proprietaire devient le groupe Administrateurs (un compte proprietaire pourrait se redonner les
    # droits sans elevation), et le contenu existant n'a plus que les droits herites du dossier.
    & icacls $Path /setowner '*S-1-5-32-544' /T /C /Q | Out-Null
    if (@(Get-ChildItem -LiteralPath $Path -Force).Count -gt 0) { & icacls (Join-Path $Path '*') /reset /T /C /Q | Out-Null }
    & icacls $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
    if (-not (Test-WRLSddl -Sddl (Get-Acl -LiteralPath $Path).Sddl)) {
        throw "Could not restrict $Path to SYSTEM and Administrators. The scheduled task runs scripts from it as SYSTEM: installation stopped."
    }
}

# Lit un tableau JSON. Sous PowerShell 5.1, ConvertFrom-Json emet le tableau en UN seul objet :
# @(... | ConvertFrom-Json) donnait un tableau contenant un tableau des qu'il y avait 2 comptes.
function Read-WRLList {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    try { $v = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json } catch { return }
    foreach ($e in $v) { if ($e) { [string]$e } }
}

function Write-WRLList {
    param([Parameter(Mandatory)][string]$Path, [string[]]$Items = @())
    $json = ConvertTo-Json -InputObject @($Items | Where-Object { $_ })
    Write-WRLFile -Path $Path -Bytes ([Text.Encoding]::UTF8.GetBytes($json))
}

# Met la tache planifiee en pause et attend la fin du passage en cours. Stop-ScheduledTask pouvait tuer
# le script entre le changement de mot de passe et la sauvegarde de l'etat.
function Suspend-WRLTask {
    param([int]$TimeoutSec = 120)
    $t = Get-ScheduledTask -TaskName 'win-roll-lock' -ErrorAction SilentlyContinue
    if (-not $t) { return $false }
    $t | Disable-ScheduledTask | Out-Null
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        $i = Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -like '*Update-RollingPass.ps1*' }
        if (-not $i) { return $true }
        Start-Sleep -Milliseconds 500
    }
    Write-Log 'Un passage est toujours en cours apres le delai' 'WARN'
    return $true
}

# Etat chiffre (DPAPI machine) : dernier mot de passe applique, necessaire pour
# ChangePassword(ancien, nouveau) et donc pour ne PAS casser les cles DPAPI de l'utilisateur.
function Save-State {
    param([Parameter(Mandatory)][hashtable]$State)
    Add-Type -AssemblyName System.Security
    $json  = $State | ConvertTo-Json -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    $enc   = [Security.Cryptography.ProtectedData]::Protect($bytes, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
    Write-WRLFile -Path (Get-WRLPath 'state.dat') -Bytes $enc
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

# $true / $false, ou $null si l'information n'est pas lisible.
function Test-AccountLocked {
    param([Parameter(Mandatory)][string]$User)
    try { return [bool]([ADSI]"WinNT://$env:COMPUTERNAME/$User,user").InvokeGet('IsAccountLocked') }
    catch { return $null }
}

function Unlock-Account {
    param([Parameter(Mandatory)][string]$User)
    $u = [ADSI]"WinNT://$env:COMPUTERNAME/$User,user"
    $u.InvokeSet('IsAccountLocked', $false)
    $u.CommitChanges()
}

# Isole pour pouvoir etre remplace dans les tests.
function Invoke-AdsiChangePassword {
    param([string]$User, [string]$Old, [string]$New)
    $u = [ADSI]"WinNT://$env:COMPUTERNAME/$User,user"
    $u.ChangePassword($Old, $New)
}

# Retourne 'CHANGE' (avec ancien mot de passe, DPAPI preserve) ou 'RESET' (reinitialisation admin).
# $Old : un ou plusieurs anciens mots de passe possibles, essayes dans l'ordre.
function Set-AccountPassword {
    param(
        [Parameter(Mandatory)][string]$User,
        [Parameter(Mandatory)][AllowEmptyString()][string]$New,
        [AllowNull()][AllowEmptyCollection()][AllowEmptyString()][string[]]$Old
    )
    # Ancien mot de passe vide = compte sans mot de passe : ChangePassword est
    # impossible (Windows refuse une chaine vide), on va directement en RESET.
    $candidates = @($Old | Where-Object { $_ } | Select-Object -Unique)
    if ($candidates.Count -gt 0) {
        # Compte verrouille (10 essais rates, reglage par defaut de Windows 11) : ChangePassword echoue
        # meme avec le bon ancien mot de passe. Sans ce deverrouillage on tombait en RESET, ce qui
        # detruit les mots de passe enregistres du compte.
        if (Test-AccountLocked -User $User) {
            try { Unlock-Account -User $User; Write-Log "Compte '$User' verrouille par des essais rates : deverrouille pour changer le code" 'WARN' }
            catch { Write-Log "Deverrouillage impossible: $($_.Exception.Message)" 'WARN' }
        }
        foreach ($o in $candidates) {
            try {
                Invoke-AdsiChangePassword -User $User -Old $o -New $New
                return 'CHANGE'
            } catch {
                Write-Log "ChangePassword a echoue ($($_.Exception.Message))" 'WARN'
            }
        }
        Write-Log 'Aucun ancien mot de passe connu accepte, bascule sur reinitialisation' 'WARN'
    }
    if ($New -eq '') { $secure = New-Object System.Security.SecureString }
    else { $secure = ConvertTo-SecureString $New -AsPlainText -Force }
    Set-LocalUser -Name $User -Password $secure
    return 'RESET'
}

# Mots de passe que le compte peut avoir d'apres l'etat : le dernier verifie, et celui qui etait en
# cours d'application si le passage precedent a ete coupe (arret du PC, tache tuee).
function Get-KnownPasswords {
    param($State, [Parameter(Mandatory)][string]$User)
    if (-not $State -or $State.User -ne $User) { return }
    foreach ($n in 'Password', 'Pending') {
        if ($State.PSObject.Properties[$n] -and $State.$n) { [string]$State.$n }
    }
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
    $known = @(Get-KnownPasswords -State $state -User $User)
    $lastGood = ''
    if ($state -and ($state.User -eq $User)) {
        $lastGood = [string]$state.Password
        if ($lastGood -ceq $Target -and $known.Count -eq 1) {
            # L'etat dit "a jour" : on le verifie quand meme (mot de passe change a la main,
            # restauration systeme, etat copie d'une autre machine...).
            $v = Test-LocalCredential -User $User -Password $Target
            # Un compte verrouille refuse aussi le BON mot de passe : ce n'est pas un refus du code.
            if ($v -eq $false -and (Test-AccountLocked -User $User)) {
                Write-Log "Compte '$User' verrouille par des essais rates : le code n'est pas remis en cause" 'WARN'
                $v = $null
            }
            if ($v -ne $false) {
                # Le compte avait deja le code du jour a l'installation : l'etat doit quand meme quitter INIT.
                if ($state.Mode -eq 'INIT') { Save-State @{ User = $User; Password = $Target; Mode = $Mode; Updated = (Get-Date).ToString('o') } }
                return [pscustomobject]@{ Changed = $false; Method = 'NONE'; Verified = $v }
            }
            Write-Log "L'etat dit a jour mais '$User' refuse le code attendu (change en dehors de win-roll-lock ?) : reinitialisation" 'WARN'
            $known = @()
        }
    }
    # Note l'intention AVANT de toucher au compte : si le PC s'eteint juste apres, le passage suivant
    # connait les deux mots de passe possibles et n'a pas besoin d'une reinitialisation.
    try { Save-State @{ User = $User; Password = $lastGood; Pending = $Target; Mode = $Mode; Updated = (Get-Date).ToString('o') } }
    catch { Write-Log "Etat non ecrit avant le changement: $($_.Exception.Message)" 'WARN' }

    $how = Set-AccountPassword -User $User -New $Target -Old $known
    $ok  = Test-LocalCredential -User $User -Password $Target
    if ($ok -eq $false -and $how -eq 'CHANGE') {
        # ChangePassword n'a pas leve d'erreur : on laisse a Windows le temps de propager avant de conclure.
        Start-Sleep -Seconds 2
        $ok = Test-LocalCredential -User $User -Password $Target
        if ($ok -eq $false -and -not (Test-AccountLocked -User $User)) {
            Write-Log 'Verification KO apres ChangePassword, reinitialisation' 'WARN'
            $how = Set-AccountPassword -User $User -New $Target -Old $null
            $ok  = Test-LocalCredential -User $User -Password $Target
        }
    }
    if ($ok -eq $false -and (Test-AccountLocked -User $User)) { $ok = $null }   # verrouille : non verifiable, pas refuse
    if ($ok -ne $false) {
        Save-State @{ User = $User; Password = $Target; Mode = $Mode; Updated = (Get-Date).ToString('o') }
    } else {
        Write-Log "Mot de passe NON verifie apres $how : nouvel essai au prochain passage" 'ERROR'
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