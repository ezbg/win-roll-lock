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

# SID des comptes du groupe Administrateurs, plus celui du compte eleve qui execute le script.
function Get-WRLAdminSids {
    $sids = @(Get-WRLCurrentSid)
    try { $sids += @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { $_.SID.Value }) }
    catch {
        # Meme panne que dans Get-LocalAdminNames (SID orphelin dans le groupe) : un nom suffit a retrouver le SID.
        # Au pire on ne connait que le compte courant : le dossier est juge plus severement, jamais moins.
        try {
            foreach ($n in (Get-LocalAdminNames)) {
                $u = Get-LocalUser -Name $n -ErrorAction SilentlyContinue
                if ($u) { $sids += $u.SID.Value }
            }
        } catch { Write-Log "Liste des administrateurs illisible: $($_.Exception.Message)" 'WARN' }
    }
    return @($sids | Where-Object { $_ } | Select-Object -Unique)
}

# Droits d'une ACE (forme SDDL) qui permettent de modifier, supprimer ou reprendre le controle.
function Test-WRLWriteRights {
    param([string]$Rights)
    if ($Rights -match '^0x') { return (([Convert]::ToInt64($Rights, 16) -band 0x500D0156) -ne 0) }
    foreach ($m in [regex]::Matches($Rights, '..')) {
        if ($m.Value -notin @('FR', 'FX', 'GR', 'GX', 'RC', 'CC', 'SW', 'WP', 'LO')) { return $true }
    }
    return $false
}

# 'ok'     : seuls SYSTEM et Administrateurs, heritage coupe.
# 'repair' : aucun compte standard n'a jamais pu y ecrire. Cas courant : "Continuer" dans l'Explorateur
#            pour lire log.txt ajoute le compte de l'utilisateur (admin) aux droits du dossier.
# 'unsafe' : un compte non administrateur est proprietaire ou peut ecrire.
function Get-WRLFolderTrust {
    param([Parameter(Mandatory)][string]$Sddl, [string[]]$AdminSids = @())
    if (Test-WRLSddl -Sddl $Sddl) { return 'ok' }
    if ($Sddl -cnotmatch '^O:(?<owner>[A-Z]{2}|S-1-[0-9-]+)(G:[^:]*?)?D:(?<flags>[A-Z]*)(?<aces>(\([^)]*\))+)') { return 'unsafe' }
    $trusted = @('BA', 'SY', 'LA', 'S-1-5-32-544', 'S-1-5-18') + $AdminSids
    $aces = $Matches['aces']
    if ($trusted -notcontains $Matches['owner']) { return 'unsafe' }
    foreach ($m in [regex]::Matches($aces, '\(([^)]*)\)')) {
        $f = $m.Groups[1].Value.Split(';')
        if ($f[0] -eq 'D' -or $trusted -contains $f[5]) { continue }
        if (Test-WRLWriteRights $f[2]) { return 'unsafe' }
    }
    return 'repair'
}

$script:WRLNames = @('config.json', 'config.removed.json', 'state.dat', 'last_known_time.txt', 'last_sync.txt',
    'created_accounts.json', 'policy_original.json', 'log.txt', 'log.txt.old', 'run.lock', 'src', 'staging')

function Get-WRLCurrentSid { [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }

# Prepare le dossier d'installation AVANT d'y ecrire quoi que ce soit : SYSTEM execute les scripts qu'il
# contient, et C:\ProgramData laisse tout le monde creer des dossiers. Rien n'est deplace ici : l'utilisateur
# peut encore annuler. Retourne le dossier de travail, et s'il s'agit deja du dossier definitif.
function Resolve-WRLFolder {
    param([Parameter(Mandatory)][string]$Path)
    Restore-WRLLeftover -Path $Path
    if (-not (Test-Path -LiteralPath $Path)) {
        New-WRLSecureFolder -Path $Path
        return [pscustomobject]@{ Work = $Path; Trusted = $true }
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer) { throw "$Path exists and is not a folder." }
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$Path is a link to another folder: refused. Delete it, then run the installer again." }
    $foreign = @(Get-ChildItem -LiteralPath $Path -Force | Where-Object { $script:WRLNames -notcontains ($_.Name -replace '\.tmp$', '') })
    if ($foreign.Count -gt 0) { throw "$Path contains files that do not belong to win-roll-lock ($($foreign[0].Name)). Nothing was changed." }

    $trust = Get-WRLFolderTrust -Sddl (Get-Acl -LiteralPath $Path).Sddl -AdminSids (Get-WRLAdminSids)
    if ($trust -eq 'unsafe') {
        $new = '{0}.new-{1}' -f $Path, [guid]::NewGuid().ToString('N')
        New-WRLSecureFolder -Path $new
        Write-Host "  $Path can be modified by a standard account. It will be replaced once you confirm." -ForegroundColor Yellow
        return [pscustomobject]@{ Work = $new; Trusted = $false }
    }
    Set-WRLFolderRights -Path $Path
    if ($trust -eq 'repair') { Write-Host "  Permissions of $Path put back to SYSTEM and Administrators only." -ForegroundColor Yellow }
    return [pscustomobject]@{ Work = $Path; Trusted = $true }
}

# Installation coupee entre les deux renommages d'un remplacement : le nouveau dossier est complet, il ne
# lui manque que son nom.
function Restore-WRLLeftover {
    param([Parameter(Mandatory)][string]$Path)
    $left = @(Get-ChildItem -LiteralPath (Split-Path $Path -Parent) -Directory -Filter "$(Split-Path $Path -Leaf).new-*" -ErrorAction SilentlyContinue |
        Where-Object { (Test-WRLSddl -Sddl (Get-Acl -LiteralPath $_.FullName).Sddl) } |
        Sort-Object LastWriteTime -Descending)
    if (Test-Path -LiteralPath $Path) {
        # Replacement stopped before the renaming: the folder in place is still the good one.
        foreach ($l in $left) { Remove-Item -LiteralPath $l.FullName -Recurse -Force -ErrorAction SilentlyContinue }
        return
    }
    $left = @($left | Where-Object { Test-Path (Join-Path $_.FullName 'config.json') })
    if ($left.Count -gt 0) {
        Publish-WRLFolder -From $left[0].FullName -To $Path
        Write-Host '  Interrupted installation found: its folder was put back in place.' -ForegroundColor Yellow
    }
}

# Renomme vers le nom definitif. Directory.Move echoue si la cible existe : un dossier recree entre-temps
# par un autre compte n'est jamais adopte.
function Publish-WRLFolder {
    param([Parameter(Mandatory)][string]$From, [Parameter(Mandatory)][string]$To)
    try { [IO.Directory]::Move($From, $To) }
    catch { throw "Could not create $To ($($_.Exception.Message)). Another program or account may have created it: delete it, then run the installer again." }
}

# Cree le dossier sous un nom imprevisible, le protege, puis seulement lui donne son nom.
function New-WRLSecureFolder {
    param([Parameter(Mandatory)][string]$Path)
    $tmp = '{0}.new-{1}' -f $Path, [guid]::NewGuid().ToString('N')
    New-WRLProtectedDirectory -Path $tmp
    try {
        Set-WRLFolderRights -Path $tmp
        Publish-WRLFolder -From $tmp -To $Path
    } catch {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
        throw
    }
}

# Droits poses a la creation : aucune fenetre pendant laquelle le dossier est ouvert a tous.
function New-WRLProtectedDirectory {
    param([Parameter(Mandatory)][string]$Path)
    $sec = New-Object System.Security.AccessControl.DirectorySecurity
    $sec.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)', [Security.AccessControl.AccessControlSections]::Access)
    [void][IO.Directory]::CreateDirectory($Path, $sec)
}

# Le proprietaire devient le groupe Administrateurs (un compte proprietaire pourrait se redonner les droits
# sans elevation), les ACE explicites en trop disparaissent, et le contenu n'a plus que les droits herites.
function Set-WRLFolderRights {
    param([Parameter(Mandatory)][string]$Path)
    & icacls $Path /setowner '*S-1-5-32-544' /T /C /Q | Out-Null
    if (@(Get-ChildItem -LiteralPath $Path -Force).Count -gt 0) { & icacls (Join-Path $Path '*') /reset /T /C /Q | Out-Null }
    & icacls $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
    # /grant:r ne remplace que les ACE des SID nommes : on retire celles des autres une par une.
    foreach ($m in [regex]::Matches((Get-Acl -LiteralPath $Path).Sddl, '\([^;]*;[^;]*;[^;]*;[^;]*;[^;]*;(S-1-[0-9-]+|[A-Z]{2})\)')) {
        $sid = $m.Groups[1].Value
        if ($sid -in @('BA', 'SY')) { continue }
        if ($sid -notmatch '^S-1-') { $sid = (New-Object Security.Principal.SecurityIdentifier($sid)).Value }
        & icacls $Path /remove "*$sid" /Q | Out-Null
    }
    if (-not (Test-WRLSddl -Sddl (Get-Acl -LiteralPath $Path).Sddl)) {
        throw "Could not restrict $Path to SYSTEM and Administrators. The scheduled task runs scripts from it as SYSTEM: installation stopped."
    }
}

# Strategie d'origine sauvegardee, ou $null si le fichier est absent, abime ou contient des valeurs impossibles.
function Read-WRLPolicyBackup {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $max = @{ MinimumPasswordAge = 998; MaximumPasswordAge = 999; MinimumPasswordLength = 128; PasswordComplexity = 1; PasswordHistorySize = 24 }
    $h = @{}
    try {
        $o = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($p in $o.PSObject.Properties) {
            $v = [int]$p.Value
            $min = if ($p.Name -eq 'MaximumPasswordAge') { -1 } else { 0 }
            if (-not $max.ContainsKey($p.Name) -or $v -lt $min -or $v -gt $max[$p.Name]) { return $null }
            $h[$p.Name] = $v
        }
    } catch { return $null }
    if ($h.Count -eq 0) { return $null }
    return $h
}

# Lit un tableau JSON. Sous PowerShell 5.1, ConvertFrom-Json emet le tableau en UN seul objet :
# @(... | ConvertFrom-Json) donnait un tableau contenant un tableau des qu'il y avait 2 comptes.
function Read-WRLList {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    try { $v = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json } catch { return }
    foreach ($e in $v) { if ($e) { [string]$e } }
}

function Write-WRLList {
    param([Parameter(Mandatory)][string]$Path, [string[]]$Items = @())
    $json = ConvertTo-Json -InputObject @($Items | Where-Object { $_ })
    Write-WRLFile -Path $Path -Bytes ([Text.Encoding]::UTF8.GetBytes($json))
}

function Test-WRLRunning {
    [bool](Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like '*Update-RollingPass.ps1*' })
}

# Bloque les passages de la tache pendant une mise a jour ou une desinstallation. La tache n'est JAMAIS
# desactivee : une fenetre fermee au mauvais moment la laissait desactivee, donc un code fige. Ici Windows
# libere tout a la mort du processus.
# Deux verrous : run.lock (cette version) et le mutex Global\win-roll-lock (versions precedentes).
function Enter-WRLExclusive {
    param([switch]$Untrusted, [int]$TimeoutMs = 120000)
    $busy  = 'The scheduled task or another win-roll-lock window is still running. Try again in a minute.'
    $mutex = $null
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not $mutex) {
        $m = $null
        try {
            $m = New-Object System.Threading.Mutex($false, 'Global\win-roll-lock')
            if ($m.WaitOne(500)) { $mutex = $m }
        }
        catch {
            $e = $_.Exception
            while ($e.InnerException) { $e = $e.InnerException }
            # Abandonne = instance precedente tuee, le mutex est a nous. Acces refuse = cree par un autre compte.
            if ($e -is [System.Threading.AbandonedMutexException]) { $mutex = $m } else { Start-Sleep -Milliseconds 300 }
        }
        if ($mutex) { break }
        if ($m) { $m.Dispose() }
        # Tenu alors qu'aucun passage ne tourne : un autre programme l'occupe, il ne protege plus rien.
        if ($sw.ElapsedMilliseconds -gt 3000 -and -not (Test-WRLRunning)) { break }
        if ($sw.ElapsedMilliseconds -gt $TimeoutMs) { throw $busy }
    }
    $file = $null
    if (Test-Path -LiteralPath $script:WRLRoot) {
        $file = Enter-WRLLock -TimeoutMs $(if ($Untrusted) { 5000 } else { $TimeoutMs })
        if (-not $file -and (-not $Untrusted -or (Test-WRLRunning))) {
            if ($mutex) { $mutex.ReleaseMutex(); $mutex.Dispose() }
            throw $busy
        }
    }
    return [pscustomobject]@{ Mutex = $mutex; File = $file }
}

function Exit-WRLExclusive {
    param($Held, [switch]$FileOnly)
    if (-not $Held) { return }
    if ($Held.File) { $Held.File.Dispose(); $Held.File = $null }
    if ($Held.Mutex -and -not $FileOnly) { $Held.Mutex.ReleaseMutex(); $Held.Mutex.Dispose(); $Held.Mutex = $null }
}

# Copie les scripts un par un, chacun d'un seul coup, Update-RollingPass.ps1 en dernier : coupee n'importe ou,
# la copie laisse un ensemble qui fonctionne (l'ancien script avec les nouvelles fonctions).
function Copy-WRLScripts {
    param([Parameter(Mandatory)][string]$From, [Parameter(Mandatory)][string]$To)
    if (-not (Test-Path -LiteralPath $To)) { [void](New-Item -ItemType Directory -Path $To) }
    foreach ($f in (Get-ChildItem -LiteralPath $From -Filter *.ps1 | Sort-Object { $_.Name -eq 'Update-RollingPass.ps1' })) {
        Write-WRLFile -Path (Join-Path $To $f.Name) -Bytes ([IO.File]::ReadAllBytes($f.FullName))
    }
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
    param([string]$Path = (Get-WRLPath 'state.dat'))
    $p = $Path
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

# LogonUserW, declare sans Add-Type -MemberDefinition : pas de compilation (donc pas d'attente apres une
# mise en veille) ni de DLL temporaire executee par SYSTEM.
function Get-WRLLogonApi {
    if ($script:WRLLogonApi) { return $script:WRLLogonApi }
    $name = New-Object Reflection.AssemblyName('WRLNative')
    $mod  = [Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly($name, [Reflection.Emit.AssemblyBuilderAccess]::Run).DefineDynamicModule('WRLNative')
    $type = $mod.DefineType('WRLNative.Api', [Reflection.TypeAttributes]'Public, Class')
    $ctor = [Runtime.InteropServices.DllImportAttribute].GetConstructor([type[]]@([string]))
    $fields = [Reflection.FieldInfo[]]@([Runtime.InteropServices.DllImportAttribute].GetField('SetLastError'), [Runtime.InteropServices.DllImportAttribute].GetField('CharSet'))
    $values = [object[]]@($true, [Runtime.InteropServices.CharSet]::Unicode)
    foreach ($f in @(
            @('LogonUserW', 'advapi32.dll', [type[]]@([string], [string], [string], [int], [int], [IntPtr].MakeByRefType())),
            @('CloseHandle', 'kernel32.dll', [type[]]@([IntPtr])))) {
        $m = $type.DefineMethod($f[0], [Reflection.MethodAttributes]'Public, Static, PinvokeImpl', [bool], $f[2])
        $m.SetCustomAttribute((New-Object Reflection.Emit.CustomAttributeBuilder($ctor, [object[]]@($f[1]), $fields, $values)))
    }
    $script:WRLLogonApi = $type.CreateType()
    return $script:WRLLogonApi
}
$script:WRLLogonApi = $null

# Verifie qu'un couple utilisateur/mot de passe local est valide.
# Retourne $true (valide), $false (refuse) ou $null (verification impossible, ex: service
# pas encore pret au demarrage). Ne JAMAIS traiter $null comme un refus : cela declencherait
# une reinitialisation admin inutile, qui detruit les cles DPAPI de l'utilisateur
# (mots de passe enregistres du navigateur, Gestionnaire d'identification, EFS...).
# Avant : PrincipalContext.ValidateCredentials. Mesure sur un vrai Windows : apres un refus, il continue a
# refuser un mot de passe devenu bon (encore 15 s plus tard, et depuis un autre processus), ce qui
# provoquait justement cette reinitialisation. LogonUser repond juste.
# NB : PSAvoidUsingPlainTextForPassword est supprime volontairement, LogonUser n'accepte qu'une chaine.
# Le plaintext vit le temps de l'appel, il n'est ni logge ni persiste.
function Test-LocalCredential {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '',
        Justification = 'LogonUser requires a plain string')]
    param(
        [Parameter(Mandatory)][string]$User,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Password
    )
    try {
        $api = Get-WRLLogonApi
        $code = 0
        foreach ($logon in 3, 2) {   # reseau, puis interactif si le compte n'a pas le droit d'ouvrir une session reseau
            $h = [IntPtr]::Zero
            $ok = $api::LogonUserW($User, '.', $Password, $logon, 0, [ref]$h)
            $code = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
            if ($ok) { $null = $api::CloseHandle($h); return $true }
            if ($code -ne 1385) { break }
        }
        # 1326 : mauvais mot de passe. 1909 : compte verrouille (l'appelant le teste a part).
        if ($code -in 1326, 1909) { return $false }
        # Mot de passe juste, mais expire ou a changer a la prochaine ouverture de session.
        if ($code -in 1330, 1907) { return $true }
        Write-Log "Verification du mot de passe impossible: erreur Windows $code" 'WARN'
        return $null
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
    $null = $u.InvokeSet('IsAccountLocked', $false)
    $null = $u.CommitChanges()
}

# Isole pour pouvoir etre remplace dans les tests.
function Invoke-AdsiChangePassword {
    param([string]$User, [string]$Old, [string]$New)
    $u = [ADSI]"WinNT://$env:COMPUTERNAME/$User,user"
    $null = $u.ChangePassword($Old, $New)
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
    if (-not $State) { return }
    if ($State.User -ne $User) {
        # Changement de compte coupe avant l'ecriture de la config : la tache s'occupe encore de l'ancien.
        $prev = $State.PSObject.Properties['Previous']
        if ($prev -and $prev.Value -and $prev.Value.User -eq $User -and $prev.Value.Password) { [string]$prev.Value.Password }
        return
    }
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