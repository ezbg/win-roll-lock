# Install.ps1 : installs win-roll-lock with anti-lockout safeguards
# Self-elevates to administrator BEFORE anything else.
[CmdletBinding()]
param(
    [string]$User = '',
    [string]$Format = '',
    [string]$Prefix = '',
    [string]$MasterCode = '',
    [string]$Root = 'C:\ProgramData\win-roll-lock',
    [switch]$NoPause
)

# ============================================================
# 1. AUTO-ELEVATION — first thing executed
# ============================================================
$current = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = $current.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    Write-Host 'Elevation required. Relaunching as administrator...' -ForegroundColor Yellow

    $self = $PSCommandPath
    if ([string]::IsNullOrEmpty($self)) { $self = $MyInvocation.MyCommand.Path }
    if ([string]::IsNullOrEmpty($self)) { $self = $MyInvocation.MyCommand.Definition }
    if ([string]::IsNullOrEmpty($self)) {
        Write-Host 'Cannot determine script path. Aborting.' -ForegroundColor Red
        exit 1
    }

    $quotedSelf = '"' + $self + '"'
    $argsList = @(
        '-NoProfile'
        '-ExecutionPolicy', 'Bypass'
        '-File',   $quotedSelf
        '-Root',   ('"' + $Root.TrimEnd('\') + '"')
    )
    if ($Format)     { $argsList += @('-Format',     ('"' + $Format     + '"')) }
    if ($User)       { $argsList += @('-User',       ('"' + $User       + '"')) }
    if ($Prefix)     { $argsList += @('-Prefix',     ('"' + $Prefix     + '"')) }
    # The MasterCode is not forwarded: a command line is visible to every process and can end up in the
    # event log. The elevated window asks for it.
    if ($MasterCode) { Write-Host 'The MasterCode will be asked again in the administrator window.' -ForegroundColor Yellow }
    if ($NoPause)    { $argsList += '-NoPause' }
    $argString = $argsList -join ' '

    try {
        $p = Start-Process -FilePath 'powershell.exe' `
                           -ArgumentList $argString `
                           -Verb RunAs `
                           -PassThru `
                           -ErrorAction Stop
    } catch {
        Write-Host ''
        Write-Host 'Failed to start elevated process.' -ForegroundColor Red
        Write-Host "Reason: $($_.Exception.Message)" -ForegroundColor DarkRed
        Write-Host ''
        Write-Host 'Tip: is UAC enabled? Right-click PowerShell -> Run as administrator.' -ForegroundColor Yellow
        Write-Host ''
        Write-Host 'Press any key to close...' -ForegroundColor Yellow
        $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
        exit 1
    }

    if (-not $p) {
        Write-Host 'Start-Process returned nothing.' -ForegroundColor Red
        exit 1
    }

    $p.WaitForExit()
    exit $p.ExitCode
}

# ============================================================
# 2. ADMIN — from here we are elevated
# ============================================================
$ErrorActionPreference = 'Stop'

function Wait-BeforeExit {
    param([int]$Code)
    if (-not $NoPause) {
        Write-Host ''
        Write-Host 'Press any key to close...' -ForegroundColor Yellow
        $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
    }
    exit $Code
}

# Stops with a readable message: a plain 'throw' here closed the elevated window at once.
function Stop-Install {
    param([string]$Message)
    Write-Host ''
    Write-Host $Message -ForegroundColor Red
    Wait-BeforeExit 1
}

# Détecte la racine du dépôt quel que soit l'emplacement du script :
#  - Setup\Install.ps1   → parent = racine du repo
#  - Install.ps1 (racine) → $PSScriptRoot = racine du repo
$repoCandidates = @(
    (Split-Path $PSScriptRoot -Parent),
    $PSScriptRoot
)
$repo = $repoCandidates | Where-Object {
    $_ -and (Test-Path (Join-Path $_ 'src\Common.ps1'))
} | Select-Object -First 1

if (-not $repo) {
    Stop-Install "Cannot find 'src\Common.ps1' next to the Setup folder. If you opened the ZIP, extract it completely first."
}

. (Join-Path $repo 'src\Common.ps1')
. (Join-Path $repo 'src\Security-Policy.ps1')
. (Join-Path $repo 'src\Time-Sync.ps1')

$Root = $Root.TrimEnd('\')
Set-WRLRoot $Root

# Only day / month / year fields: 'mm' means minutes in a .NET format, the password would change every minute.
if ($Format -and $Format -cnotmatch '^(dd|MM|yyyy|yy)+$') {
    Stop-Install "Invalid -Format '$Format'. Use ddMM or MMdd (case matters)."
}

# Installation deja presente ? (reinstallation par-dessus). Dans ce cas, une annulation ne doit
# PAS supprimer le dossier (la tache planifiee tourne encore et en a besoin), et la sauvegarde de
# la strategie d'origine ne doit pas etre ecrasee par la strategie deja modifiee.
$priorInstall = $false   # computed once the folder has been checked

# Detecte la convention de date locale pour proposer le bon format de rolling.
# Retourne 'ddMM' (jour d'abord, majorite du monde) ou 'MMdd' (mois d'abord, US).
function Get-DefaultDateFormat {
    try {
        $culture = [System.Globalization.CultureInfo]::CurrentCulture
        $pattern = $culture.DateTimeFormat.ShortDatePattern

        $firstSep = $pattern.IndexOfAny([char[]]'/.-')
        $leading  = if ($firstSep -gt 0) { $pattern.Substring(0, $firstSep) } else { $pattern }

        if ($leading -match '^y+$') {
            $rest = $pattern.Substring($firstSep + 1)
            $nextSep = $rest.IndexOfAny([char[]]'/.-')
            $leading = if ($nextSep -gt 0) { $rest.Substring(0, $nextSep) } else { $rest }
        }

        if ($leading -match '^d') { return 'ddMM' }
        if ($leading -match '^M') { return 'MMdd' }
        return 'ddMM'
    } catch {
        return 'ddMM'
    }
}

# --- Windows Hello detection (real check, no false positives) ---
function Test-WindowsHelloEnabled {
    try {
        $output = & dsregcmd /status 2>$null
        foreach ($line in $output) {
            if ($line -match '^\s*NgcSet\s*:\s*(\w+)') {
                return ($matches[1] -eq 'YES')
            }
        }
        return $false
    } catch {
        return $false
    }
}
if (Test-WindowsHelloEnabled) {
    Write-Host ''
    Write-Host '============================================================' -ForegroundColor Yellow
    Write-Host '  WINDOWS HELLO DETECTED' -ForegroundColor Yellow
    Write-Host '============================================================' -ForegroundColor Yellow
    Write-Host ''
    Write-Host '  Windows Hello (PIN, fingerprint, face) is enabled on' -ForegroundColor White
    Write-Host '  this machine. win-roll-lock only changes the TRADITIONAL' -ForegroundColor White
    Write-Host '  account password, NOT the Hello PIN.' -ForegroundColor White
    Write-Host ''
    Write-Host '  At the logon screen, choose the PASSWORD option' -ForegroundColor Gray
    Write-Host '  (not the PIN) to use the rolling password.' -ForegroundColor Gray
    Write-Host ''
    $helloAck = Read-Host 'Continue anyway? (Y/N)'
    if ($helloAck -notmatch '^(y|yes|o|oui)$') { Stop-Install 'Installation cancelled. Nothing was changed.' }
}

if ([string]::IsNullOrEmpty($MasterCode)) {
    # Preview avec le format detecte — le format sera confirme plus tard,
    # juste avant la dry run.
    $previewFmt = if ($Format) { $Format } else { Get-DefaultDateFormat }
    $sample = Get-RollingPassword -LocalDate (Get-Date) -Format $previewFmt
    Write-Host ''
    Write-Host '============================================================' -ForegroundColor Cyan
    Write-Host '  MASTER CODE' -ForegroundColor Cyan
    Write-Host '============================================================' -ForegroundColor Cyan
    Write-Host ''
    Write-Host '  A FIXED fallback password used ONLY if the system clock' -ForegroundColor White
    Write-Host '  is corrupted AND the machine is offline.' -ForegroundColor White
    Write-Host ''
    Write-Host "  Normal days  :  the daily code (ex: $sample today)" -ForegroundColor Gray
    Write-Host '  Emergency    :  this MasterCode (ex: 1234)' -ForegroundColor Gray
    Write-Host ''
    Write-Host '  Write it down and keep it offline.' -ForegroundColor Yellow
    Write-Host '============================================================' -ForegroundColor Cyan
    Write-Host ''
    $MasterCode = Read-Host 'MasterCode'
    if ([string]::IsNullOrEmpty($MasterCode)) { Stop-Install 'MasterCode is required. Nothing was changed.' }
}

function ConvertTo-Plain([SecureString]$s) {
    $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}

# Execute un scriptblock dans un runspace dedie, avec un spinner sur UNE seule
# ligne qui tourne JUSQU'A ce que le job finisse (ou timeout). Retourne le
# dernier objet emis par le scriptblock.
function Invoke-WithSpinner {
    param(
        [Parameter(Mandatory)][scriptblock]$ScriptBlock,
        [object[]]$Arguments = @(),
        [string]$Message = 'Working',
        [int]$TimeoutMs = 30000
    )

    $ps = [powershell]::Create()
    [void]$ps.AddScript($ScriptBlock.ToString())
    foreach ($a in $Arguments) { [void]$ps.AddArgument($a) }
    $handle = $ps.BeginInvoke()

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $i  = 0
    while (-not $handle.IsCompleted -and $sw.ElapsedMilliseconds -lt $TimeoutMs) {
        $dots = '.' * (($i % 3) + 1)
        $pad  = ' ' * (3 - ($i % 3))
        Write-Host -NoNewline "`r  $Message$dots$pad"
        Start-Sleep -Milliseconds 100
        $i++
    }

    $result = $null
    if ($handle.IsCompleted) {
        $result = $ps.EndInvoke($handle) | Select-Object -Last 1
    } else {
        try { $ps.Stop() } catch { }
    }
    $ps.Dispose()
    Write-Host "`r  $Message... done."
    return $result
}

# Accounts created by THIS run. created_accounts.json also lists those of earlier installs: cancelling a
# re-install must not delete them (one of them is the recovery account).
$createdNow = New-Object System.Collections.ArrayList

function Add-CreatedAccount {
    param([Parameter(Mandatory)][string]$Name)
    [void]$createdNow.Add($Name)
    $path = Join-Path $work 'created_accounts.json'
    $list = @(Read-WRLList $path)
    if ($list -notcontains $Name) { Write-WRLList -Path $path -Items ($list + $Name) }
}

function Remove-AccountsCreatedNow {
    $path = Join-Path $work 'created_accounts.json'
    foreach ($name in @($createdNow)) {
        if ($name -eq $env:USERNAME) {
            Write-Host "  Skipping '$name' (current session)." -ForegroundColor Yellow
            continue
        }
        try {
            Remove-LocalUser -Name $name -ErrorAction Stop
            Write-Host "  Account '$name' deleted." -ForegroundColor Green
            Write-WRLList -Path $path -Items @(Read-WRLList $path | Where-Object { $_ -ne $name })
        } catch {
            Write-Host "  Failed to delete '$name': $($_.Exception.Message)" -ForegroundColor Red
        }
    }
}

# An admin reset is not neutral: Windows cannot decrypt the user's DPAPI keys and EFS files any more.
# It used to be applied silently after 3 typing mistakes.
function Confirm-AdminReset {
    Write-Host '   Without the current password, Windows must RESET it. The account then loses its saved' -ForegroundColor Yellow
    Write-Host '   passwords (browsers, Credential Manager) and its EFS-encrypted files.' -ForegroundColor Yellow
    return ((Read-Host '   Reset anyway? (Y/N)') -match '^(y|yes|o|oui)$')
}

# How to get back in, whatever the point where things stopped.
function Write-RecoveryHelp {
    Write-Host ''
    Write-Host "  If '$User' is refused at the logon screen, try in this order:" -ForegroundColor White
    Write-Host '    1. the code of the day, 2. the code of the day before, 3. your previous password.' -ForegroundColor Gray
    if ($rescue) {
        Write-Host "  Otherwise sign in with the recovery account '$($rescue.Name)' and run Setup\Uninstall.cmd:" -ForegroundColor White
        Write-Host '  it lets you set a new fixed password.' -ForegroundColor Gray
    }
}

# '$work' is where this run writes: the install folder itself, or a new protected folder that replaces it
# after your confirmation when a standard account can modify the current one.
$work           = $Root
$trusted        = $true
$undo           = $null
$folder         = $null

# What must be undone if the installation fails: nothing before these are set.
$rescue         = $null
$held           = $null
$policyTouched  = $false
$taskRegistered = $false

try {
    # First of all: nothing is written in the folder before only SYSTEM and Administrators can.
    $hasTask = [bool](Get-ScheduledTask -TaskName 'win-roll-lock' -ErrorAction SilentlyContinue)
    $folder  = Resolve-WRLFolder -Path $Root
    $work    = $folder.Work
    $trusted = $folder.Trusted
    # Files in an unsafe folder prove nothing by themselves: only the task tells that it was really installed.
    $priorInstall = $hasTask -or ($trusted -and ((Test-Path (Join-Path $Root 'state.dat')) -or (Test-Path (Join-Path $Root 'policy_original.json'))))
    Set-WRLRoot $work

    # ------------------------------------------------------------
    # 1. Account selection
    # ------------------------------------------------------------
    $isExplicitUser = $PSBoundParameters.ContainsKey('User') -and $User
    $currentUser = $env:USERNAME

    if (-not $isExplicitUser) {
        Write-Host ''
        Write-Host '1/9 Selecting target account' -ForegroundColor Cyan

        while ($true) {
            $allLocal = @(Get-LocalUser | Where-Object {
                $_.Enabled -and
                $_.PrincipalSource -eq 'Local'
            })

            $activeLocal = $allLocal | Where-Object { $_.Name -eq $currentUser } | Select-Object -First 1
            $others      = @($allLocal | Where-Object { $_.Name -ne $currentUser } | Sort-Object Name)

            $localUsers = @()
            if ($activeLocal) { $localUsers += $activeLocal }
            $localUsers += $others

            Write-Host ''
            Write-Host 'Available local accounts:' -ForegroundColor White
            Write-Host ''
            Write-Host '  [0] Create a new local account' -ForegroundColor Green
            for ($i = 0; $i -lt $localUsers.Count; $i++) {
                $name = $localUsers[$i].Name
                $tags = @()
                if ($name -eq $currentUser) { $tags += 'active' }
                $tagStr = if ($tags.Count) { '  [' + ($tags -join ', ') + ']' } else { '' }
                Write-Host ("  [{0}] {1}{2}" -f ($i + 1), $name, $tagStr)
            }
            Write-Host ''

            if (-not $activeLocal) {
                Write-Host "Note: current session user '$currentUser' is not a local account (Microsoft/Azure AD)." -ForegroundColor Yellow
                Write-Host '      Pick a LOCAL account from the list above, or create one with [0].' -ForegroundColor Yellow
                Write-Host ''
            }

            do {
                $choice = Read-Host "Select account number "
                $idx = -1
                $valid = [int]::TryParse($choice, [ref]$idx) -and $idx -ge 0 -and $idx -le $localUsers.Count
                if (-not $valid) { Write-Host 'Invalid choice. Try again.' -ForegroundColor Red }
            } while (-not $valid)

            if ($idx -eq 0) {
                Write-Host ''
                Write-Host 'Create a new local account' -ForegroundColor Cyan
                Write-Host ''

                do {
                    $newName = (Read-Host 'New account name').Trim()
                    if ([string]::IsNullOrEmpty($newName)) {
                        Write-Host 'Name cannot be empty.' -ForegroundColor Red
                        continue
                    }
                    if ($newName -match '[\\/:*?"<>|]') {
                        Write-Host 'Name contains invalid characters.' -ForegroundColor Red
                        continue
                    }
                    $exists = Get-LocalUser -Name $newName -ErrorAction SilentlyContinue
                    if ($exists) {
                        Write-Host "Account '$newName' already exists. Pick another name." -ForegroundColor Red
                        continue
                    }
                    break
                } while ($true)

                do {
                    $pwd1 = Read-Host "Password for '$newName'" -AsSecureString
                    $pwd2 = Read-Host "Confirm password" -AsSecureString
                    $plain1 = ConvertTo-Plain $pwd1
                    $plain2 = ConvertTo-Plain $pwd2
                    if ($plain1 -cne $plain2) {
                        Write-Host 'Passwords do not match. Try again.' -ForegroundColor Red
                        continue
                    }
                    break
                } while ($true)

                $addAdminAns = Read-Host "Add '$newName' to Administrators? (Y/N)"
                $addAdmin = $addAdminAns -match '^(y|yes|o|oui)$'

                try {
                    New-LocalUser -Name $newName -Password $pwd1 -PasswordNeverExpires `
                                   -Description 'win-roll-lock rolling account' | Out-Null
                    Write-Host "   Account '$newName' created." -ForegroundColor Green
                    Add-CreatedAccount -Name $newName
                    # New-LocalUser adds the account to no group: without this it is not shown on the logon screen.
                    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $newName

                    if ($addAdmin) {
                        Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $newName
                        Write-Host "   Added to Administrators." -ForegroundColor Green
                    }

                    $User = $newName
                    Write-Host "   Selected account: $User" -ForegroundColor Green
                    break
                } catch {
                    Write-Host "Failed to create account: $($_.Exception.Message)" -ForegroundColor Red
                    Write-Host 'Back to account selection.' -ForegroundColor Yellow
                    continue
                }
            }

            $User = $localUsers[$idx - 1].Name
            Write-Host "   Selected account: $User" -ForegroundColor Green
            break
        }
    } else {
        Write-Host ''
        Write-Host '1/9 Verifying target account' -ForegroundColor Cyan
    }

    $lu = Get-LocalUser -Name $User -ErrorAction Stop
    if ($lu.PrincipalSource -ne 'Local') {
        throw "Account $User is not a local Windows account (Microsoft account not supported)."
    }
    if (-not $lu.Enabled) {
        throw "Account $User is disabled."
    }
    if ($isExplicitUser) {
        Write-Host "   Account: $($lu.Name)" -ForegroundColor Green
    }

    # Re-install for another account: the previous one stops rotating and keeps its last code.
    $prevState = Read-State -Path (Join-Path $Root 'state.dat')
    if ($prevState -and $prevState.User -and $prevState.User -ne $User -and $prevState.Mode -notin 'INIT', 'FIXED' -and
        ($trusted -or (Test-LocalCredential -User $prevState.User -Password ([string]$prevState.Password)) -eq $true) -and
        (Get-LocalUser -Name $prevState.User -ErrorAction SilentlyContinue)) {
        Write-Host ''
        Write-Host "  '$($prevState.User)' will no longer rotate. Its password stays the last code applied: $($prevState.Password)" -ForegroundColor Yellow
        Write-Host '  Note it, or run Setup\Uninstall.cmd first to give this account a fixed password.' -ForegroundColor Yellow
        $ans = Read-Host "  Continue with '$User'? (Y/N)"
        if ($ans -notmatch '^(y|yes|o|oui)$') { throw 'Installation cancelled.' }
    }

    # ------------------------------------------------------------
    # 2. Recovery administrator
    # ------------------------------------------------------------
    Write-Host ''
    Write-Host '2/9 Selecting recovery administrator' -ForegroundColor Cyan

    $rescue = $null

    while ($true) {
        $adminCandidates = @()
        foreach ($n in (Get-LocalAdminNames)) {
            $u = Get-LocalUser -Name $n -ErrorAction SilentlyContinue
            if ($u -and $u.Enabled -and $u.PrincipalSource -eq 'Local' -and
                $u.Name -ne $User) {
                $adminCandidates += $u
            }
        }
        $adminCandidates = @($adminCandidates | Sort-Object Name -Unique)

        Write-Host ''
        Write-Host 'Recovery administrator is used if the rolling account gets locked.' -ForegroundColor White
        Write-Host 'It must have a FIXED password you remember.' -ForegroundColor White
        Write-Host ''
        Write-Host 'Available recovery accounts:' -ForegroundColor White
        Write-Host ''
        Write-Host '  [0] Create a new recovery account' -ForegroundColor Green
        for ($i = 0; $i -lt $adminCandidates.Count; $i++) {
            Write-Host ("  [{0}] {1}" -f ($i + 1), $adminCandidates[$i].Name)
        }
        Write-Host ''

        if ($adminCandidates.Count -eq 0) {
            Write-Host 'No eligible recovery admin found. Choose [0] to create one.' -ForegroundColor Yellow
            Write-Host ''
        }

        do {
            $choice = Read-Host 'Select account number'
            $idx = -1
            $valid = [int]::TryParse($choice, [ref]$idx) -and $idx -ge 0 -and $idx -le $adminCandidates.Count
            if (-not $valid) { Write-Host 'Invalid choice. Try again.' -ForegroundColor Red }
        } while (-not $valid)

        if ($idx -eq 0) {
            Write-Host ''
            Write-Host 'Create a new recovery account' -ForegroundColor Cyan
            Write-Host ''

            do {
                $rn = (Read-Host 'Recovery account name').Trim()
                if ([string]::IsNullOrEmpty($rn)) {
                    Write-Host 'Name cannot be empty.' -ForegroundColor Red
                    continue
                }
                if ($rn -match '[\\/:*?"<>|]') {
                    Write-Host 'Name contains invalid characters.' -ForegroundColor Red
                    continue
                }
                $exists = Get-LocalUser -Name $rn -ErrorAction SilentlyContinue
                if ($exists) {
                    Write-Host "Account '$rn' already exists. Pick another name." -ForegroundColor Red
                    continue
                }
                break
            } while ($true)

            do {
                $rp1 = Read-Host "FIXED password for '$rn'" -AsSecureString
                $rp2 = Read-Host 'Confirm password' -AsSecureString
                $plain1 = ConvertTo-Plain $rp1
                $plain2 = ConvertTo-Plain $rp2
                if ($plain1 -cne $plain2) {
                    Write-Host 'Passwords do not match. Try again.' -ForegroundColor Red
                    continue
                }
                if ([string]::IsNullOrEmpty($plain1)) {
                    Write-Host 'Password cannot be empty for a recovery account.' -ForegroundColor Red
                    continue
                }
                break
            } while ($true)

            try {
                New-LocalUser -Name $rn -Password $rp1 -PasswordNeverExpires `
                               -Description 'win-roll-lock recovery' | Out-Null
                Add-CreatedAccount -Name $rn
                Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $rn
                Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $rn
                $rescue = Get-LocalUser -Name $rn
                Write-Host "   Account '$rn' created and added to Administrators." -ForegroundColor Green
                break
            } catch {
                Write-Host "Failed to create account: $($_.Exception.Message)" -ForegroundColor Red
                Write-Host 'Back to recovery account selection.' -ForegroundColor Yellow
                continue
            }
        }

        $rn = $adminCandidates[$idx - 1].Name

        # Spinner : tourne jusqu'a ce que Test-AccountHasPassword retourne
        # $null (timeout du spinner) = inconnu : on suppose qu'il y a un mot de passe et on le demande.
        # Avant, [bool]$null donnait "pas de mot de passe" a tort.
        $hasPwdRaw = (Invoke-WithSpinner -Message 'Checking password' -Arguments @($rn, $env:COMPUTERNAME) -ScriptBlock {
            param($name, $computer)
            try {
                Add-Type -AssemblyName System.DirectoryServices.AccountManagement -ErrorAction SilentlyContinue
                $ctx = New-Object System.DirectoryServices.AccountManagement.PrincipalContext('Machine', $computer)
                try {
                    $emptyOk = [bool]$ctx.ValidateCredentials($name, '', [System.DirectoryServices.AccountManagement.ContextOptions]::Negotiate)
                    return (-not $emptyOk)
                } catch {
                    $lu = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
                    return [bool]($lu -and $lu.PasswordRequired)
                }
            } catch {
                return $null
            }
        })
        $hasPwd = ($hasPwdRaw -ne $false)

        Write-Host ''
        Write-Host "Recovery account: '$rn'" -ForegroundColor Cyan
        Write-Host 'This account is your backstop if the rolling account gets locked.' -ForegroundColor White
        Write-Host ''
        if (-not $hasPwd) {
            Write-Host '  This account currently has NO password.' -ForegroundColor Yellow
            Write-Host ''
        }

        $recoveryDone = $false
        $failCount    = 0

        while (-not $recoveryDone) {

            # --- Cas 1 : le compte a un mot de passe et il reste des essais ---
            if ($hasPwd -and $failCount -lt 3) {
                Write-Host '  Forgot password? press F to set a new one' -ForegroundColor DarkGray
                $sec   = Read-Host "  Enter the current '$rn' password" -AsSecureString
                $plain = ConvertTo-Plain $sec

                if ($plain -match '^[Ff]$') {
                    Write-Host '   OK - switching to "set a new password".' -ForegroundColor Yellow
                    $failCount = 3
                    continue
                }

                if ([string]::IsNullOrEmpty($plain)) {
                    Write-Host '   Empty password.' -ForegroundColor Red
                    continue
                }

                $ok = Invoke-WithSpinner -Message 'Checking password' -Arguments @($rn, $plain, $env:COMPUTERNAME) -ScriptBlock {
                    param($u, $p, $c)
                    try {
                        Add-Type -AssemblyName System.DirectoryServices.AccountManagement
                        $ctx = New-Object System.DirectoryServices.AccountManagement.PrincipalContext('Machine', $c)
                        return [bool]$ctx.ValidateCredentials($u, $p, [System.DirectoryServices.AccountManagement.ContextOptions]::Negotiate)
                    } catch { return $false }
                }

                if ($ok) {
                    try {
                        Set-LocalUser -Name $rn -PasswordNeverExpires $true
                        $rescue = Get-LocalUser -Name $rn
                        Write-Host "   Current password verified for '$rn' (expiration disabled)." -ForegroundColor Green
                        $recoveryDone = $true
                    } catch {
                        Write-Host "   Failed: $($_.Exception.Message)" -ForegroundColor Red
                    }
                } else {
                    $failCount++
                    if ($failCount -ge 3) {
                        Write-Host '   Too many failed attempts.' -ForegroundColor Red
                    } else {
                        Write-Host "   Invalid password ($failCount/3)." -ForegroundColor Red
                    }
                }
                continue
            }

            # --- Cas 2 : menu reduit (compte sans mdp, F, ou 3 echecs) ---
            Write-Host ''
            Write-Host '  [1] Set a NEW password' -ForegroundColor Green
            Write-Host '  [0] Back to account selection' -ForegroundColor Gray
            Write-Host ''

            $sub = (Read-Host 'Select').Trim()

            if ($sub -eq '0') {
                $rn = $null
                break
            }

            if ($sub -eq '1') {
                do {
                    $sec1 = Read-Host "NEW FIXED password for '$rn'" -AsSecureString
                    $sec2 = Read-Host 'Confirm password' -AsSecureString
                    $p1   = ConvertTo-Plain $sec1
                    $p2   = ConvertTo-Plain $sec2
                    if ($p1 -cne $p2) {
                        Write-Host '   Passwords do not match. Try again.' -ForegroundColor Red
                        continue
                    }
                    if ([string]::IsNullOrEmpty($p1)) {
                        Write-Host '   Password cannot be empty.' -ForegroundColor Red
                        continue
                    }
                    break
                } while ($true)
                try {
                    Set-LocalUser -Name $rn -Password $sec1 -PasswordNeverExpires $true
                    $rescue = Get-LocalUser -Name $rn
                    Write-Host "   New password set for '$rn'." -ForegroundColor Green
                    $recoveryDone = $true
                } catch {
                    Write-Host "   Failed: $($_.Exception.Message)" -ForegroundColor Red
                }
            } else {
                Write-Host '   Invalid choice.' -ForegroundColor Red
            }
        }

        if ($null -eq $rn) { continue }   # 0 → retour à la sélection du compte recovery
        if ($recoveryDone) { break }      # OK → on sort de la boucle while externe
    }

    Write-Host "   Recovery account: $($rescue.Name)"

    # ------------------------------------------------------------
    # 3. BitLocker
    # ------------------------------------------------------------
    Write-Host ''
    Write-Host '3/9 Verifying BitLocker' -ForegroundColor Cyan
    $blActive = $false
    try {
        $vol = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
        if ($vol.ProtectionStatus -eq 'On') { $blActive = $true }
    } catch {
        $blActive = $false
    }

    if ($blActive) {
        Write-Host 'BitLocker is active. The recovery key must be saved BEFORE continuing.' -ForegroundColor Yellow
        $ans = Read-Host 'Recovery key saved? (Y/N)'
        if ($ans -notmatch '^(y|yes|o|oui)$') { throw 'Installation cancelled.' }
    }

    # ------------------------------------------------------------
    # 4. Current password (target account)
    # ------------------------------------------------------------
    Write-Host ''
    Write-Host '4/9 Current account password' -ForegroundColor Cyan
    Write-Host ''

    # On detecte d'abord si le compte a un mot de passe, pour eviter de demander
    # quelque chose d'inutile (et eviter le message trompeur "Leave empty...").
    # Meme regle : un resultat inconnu (timeout) ne doit pas faire croire a un compte sans mot de passe,
    # sinon le 1er passage fait une reinitialisation admin et detruit les cles DPAPI du compte
    # (mots de passe enregistres du navigateur, Gestionnaire d'identification...).
    $targetHasPwdRaw = (Invoke-WithSpinner -Message 'Checking password' -Arguments @($User, $env:COMPUTERNAME) -ScriptBlock {
        param($name, $computer)
        try {
            Add-Type -AssemblyName System.DirectoryServices.AccountManagement -ErrorAction SilentlyContinue
            $ctx = New-Object System.DirectoryServices.AccountManagement.PrincipalContext('Machine', $computer)
            try {
                $emptyOk = [bool]$ctx.ValidateCredentials($name, '', [System.DirectoryServices.AccountManagement.ContextOptions]::Negotiate)
                return (-not $emptyOk)
            } catch {
                $lu = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
                return [bool]($lu -and $lu.PasswordRequired)
            }
        } catch {
            return $null
        }
    })
    $targetHasPwd = ($targetHasPwdRaw -ne $false)

    $cur = ''

    # Re-install: the saved state usually knows the current code already.
    foreach ($k in @(Get-KnownPasswords -State (Read-State -Path (Join-Path $Root 'state.dat')) -User $User)) {
        if ((Test-LocalCredential -User $User -Password $k) -eq $true) { $cur = $k; break }
    }

    if ($cur) {
        Write-Host "  Current password of '$User' already known from the existing installation." -ForegroundColor Green
    } elseif (-not $targetHasPwd) {
        Write-Host "  Account '$User' currently has NO password." -ForegroundColor Yellow
        Write-Host '  The rolling password will be set on first run.' -ForegroundColor Gray
        Write-Host ''
        $cur = ''
    } else {
        Write-Host "  Verifying the CURRENT password of '$User'." -ForegroundColor White
        Write-Host ''
        Write-Host '  Forgot password? press F to reset' -ForegroundColor DarkGray
        Write-Host ''

        $failCount = 0
        while ($true) {
            $inp = ConvertTo-Plain (Read-Host "  Enter the current '$User' password" -AsSecureString)

            if ($inp -match '^[Ff]$') {
                if (Confirm-AdminReset) { $cur = ''; break }
                continue
            }

            if ([string]::IsNullOrEmpty($inp)) {
                Write-Host '   Empty password. Type F to force reset, or retry.' -ForegroundColor Red
                continue
            }

            $ok = Invoke-WithSpinner -Message 'Checking password' -Arguments @($User, $inp, $env:COMPUTERNAME) -ScriptBlock {
                param($u, $p, $c)
                try {
                    Add-Type -AssemblyName System.DirectoryServices.AccountManagement
                    $ctx = New-Object System.DirectoryServices.AccountManagement.PrincipalContext('Machine', $c)
                    return [bool]$ctx.ValidateCredentials($u, $p, [System.DirectoryServices.AccountManagement.ContextOptions]::Negotiate)
                } catch { return $false }
            }

            if ($ok) {
                Write-Host '   Current password verified.' -ForegroundColor Green
                $cur = $inp
                break
            }

            $failCount++
            if ($failCount -ge 3) {
                Write-Host '   Too many failed attempts.' -ForegroundColor Yellow
                if (Confirm-AdminReset) { $cur = ''; break }
                $failCount = 0
                continue
            }
            Write-Host "   Invalid password ($failCount/3)." -ForegroundColor Red
        }
    }

    # ------------------------------------------------------------
    # 5. Copy files (config.json is written in step 6 once format is chosen)
    # ------------------------------------------------------------
    Write-Host ''
    Write-Host '5/9 Copying files' -ForegroundColor Cyan
    # Everything goes to 'staging' until you confirm. On a re-install the scheduled task is still running:
    # writing config.json here made it apply unconfirmed settings (up to resetting the wrong account).
    $stage = Join-Path $work 'staging'
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
    New-Item -ItemType Directory -Path (Join-Path $stage 'src') -Force | Out-Null
    Copy-Item (Join-Path $repo 'src\*') (Join-Path $stage 'src') -Recurse -Force
    foreach ($n in 'last_known_time.txt', 'last_sync.txt') {
        if ($trusted -and (Test-Path (Join-Path $Root $n))) { Copy-Item (Join-Path $Root $n) $stage }
    }

    # ------------------------------------------------------------
    # 6. Timestamp format + dry run
    # ------------------------------------------------------------
    Write-Host ''
    Write-Host '6/9 Timestamp format and dry run (nothing is modified)' -ForegroundColor Cyan

    $detected       = Get-DefaultDateFormat
    $culture        = [System.Globalization.CultureInfo]::CurrentCulture
    $display        = if ($detected -eq 'ddMM') { 'dd/MM' } else { 'MM/dd' }
    $formatExplicit = $PSBoundParameters.ContainsKey('Format') -and $Format

    $confirmed = $false
    $fromBack  = $false
    do {
        if (-not $formatExplicit -and [string]::IsNullOrEmpty($Format)) {
            if (-not $fromBack) {
                Write-Host ''
                Write-Host "Detected culture: $($culture.Name)" -ForegroundColor DarkGray
                Write-Host ''
                Write-Host '============================================================' -ForegroundColor Cyan
                Write-Host '  TIMESTAMP FORMAT' -ForegroundColor Cyan
                Write-Host '============================================================' -ForegroundColor Cyan
                Write-Host ''
                Write-Host "  The OS timestamp format on this machine is : $display" -ForegroundColor White
                Write-Host ''
                Write-Host '  This format is used to build the daily rolling password.' -ForegroundColor Gray
                Write-Host ''
                Write-Host '  Today would give:' -ForegroundColor White
                Write-Host ("    dd/MM (day first)   ->  {0}" -f (Get-RollingPassword -LocalDate (Get-Date) -Format 'ddMM')) -ForegroundColor Gray
                Write-Host ("    MM/dd (month first) ->  {0}" -f (Get-RollingPassword -LocalDate (Get-Date) -Format 'MMdd')) -ForegroundColor Gray
                Write-Host ''

                $ans = Read-Host "Use the OS format ($display)? (Y/N)"
                if ($ans -match '^(y|yes|o|oui)$') {
                    $Format = $detected
                }
            } else {
                Write-Host ''
                Write-Host '============================================================' -ForegroundColor Cyan
                Write-Host '  TIMESTAMP FORMAT' -ForegroundColor Cyan
                Write-Host '============================================================' -ForegroundColor Cyan
            }

            if ([string]::IsNullOrEmpty($Format)) {
                do {
                    Write-Host ''
                    Write-Host 'Choose the timestamp format:' -ForegroundColor White
                    Write-Host ''
                    Write-Host '  [1] MM/dd   (month first - US style)' -ForegroundColor Gray
                    Write-Host '  [2] dd/MM   (day first  - EU style)' -ForegroundColor Gray
                    Write-Host ''
                    $fmtChoice = (Read-Host 'Select (1 or 2)').Trim()
                    if ($fmtChoice -eq '1') {
                        $Format = 'MMdd'
                    } elseif ($fmtChoice -eq '2') {
                        $Format = 'ddMM'
                    } else {
                        Write-Host 'Invalid choice. Try again.' -ForegroundColor Red
                    }
                } while ([string]::IsNullOrEmpty($Format))
            }

            $fromBack = $false
            Write-Host ''
            Write-Host "Selected format: $Format" -ForegroundColor Green
        }

        # Write config.json with the chosen format
        $cfg = [ordered]@{
            User = $User; Format = $Format; Prefix = $Prefix; MasterCode = $MasterCode
            MinYear = 2026   # fixed: taken from the clock, a wrong year at install made every real network time look too old
            NtpServers = @('pool.ntp.org', 'time.cloudflare.com', 'time.windows.com')
            Banner = $true
        }
        $cfg | ConvertTo-Json | Set-Content (Join-Path $stage 'config.json') -Encoding UTF8

        # Dry run: show what the target password would be today
        Write-Host ''
        Write-Host 'Preview (nothing has been modified yet):' -ForegroundColor White
        Write-Host ''
        $dry = & (Join-Path $stage 'src\Update-RollingPass.ps1') -DryRun -Root $stage
        if (-not $dry) { throw "The preview failed: $(Get-Content (Join-Path $stage 'log.txt') -Tail 1 -Encoding UTF8 -ErrorAction SilentlyContinue)" }
        $dry | Format-List | Out-Host

        $ans = Read-Host 'Is the target password correct? (Y/N / B=back)'
        if ($ans -match '^(y|yes|o|oui)$') {
            $confirmed = $true
            break
        }
        if ($ans -match '^(b|back)$' -and -not $formatExplicit) {
            $Format   = ''
            $fromBack = $true
            continue
        }
        break
    } while ($true)

    if (-not $confirmed) {
        Write-Host ''
        Write-Host 'Installation cancelled.' -ForegroundColor Yellow

        Remove-AccountsCreatedNow
        if (-not $trusted) {
            Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
            Write-Host "  $Root was not touched." -ForegroundColor Green
        } elseif ($priorInstall) {
            Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
            Write-Host "  The existing installation in $Root is unchanged." -ForegroundColor Green
        } else {
            Remove-Item $Root -Recurse -Force -ErrorAction SilentlyContinue
            Write-Host "  Folder $Root removed." -ForegroundColor Green
        }

        Wait-BeforeExit 1
    }

    # Confirmed. From here to the end there is no question: do not close the window.
    Write-Host ''
    Write-Host 'Applying. Do not close this window. If it is interrupted, run Setup\Install.cmd again.' -ForegroundColor Yellow
    if ($priorInstall) {
        # The task stays enabled: its runs wait for these locks, and Windows frees them if this window dies.
        Set-WRLRoot $Root
        $held = Enter-WRLExclusive -Untrusted:(-not $trusted)
        Set-WRLRoot $work
        if ($trusted) {
            $undo = @{}
            $files = @('config.json', 'state.dat' | ForEach-Object { Join-Path $Root $_ }) +
                     @(Get-ChildItem (Join-Path $Root 'src') -Filter *.ps1 -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
            foreach ($f in $files) { $undo[$f] = if (Test-Path -LiteralPath $f) { [IO.File]::ReadAllBytes($f) } else { $null } }
        }
    }

    # ------------------------------------------------------------
    # 7. Security policy
    # ------------------------------------------------------------
    Write-Host ''
    Write-Host '7/9 Local security policy' -ForegroundColor Cyan
    $polBackup = Join-Path $work 'policy_original.json'
    if (-not $trusted -and $priorInstall) {
        # Data only, and only if every value makes sense. Scripts are never taken from an unsafe folder.
        $old = Read-WRLPolicyBackup (Join-Path $Root 'policy_original.json')
        if ($old) { Write-WRLFile -Path $polBackup -Bytes ([Text.Encoding]::UTF8.GetBytes(($old | ConvertTo-Json))) }
    }
    if (Test-Path $polBackup) {
        # Re-install: the current policy is already the relaxed one, keep the TRUE original.
        Write-Host '   Existing policy backup kept (re-install).' -ForegroundColor Gray
    } elseif ($priorInstall -and $hasTask) {
        Write-Host '   No usable backup of the original policy: uninstalling will only put the 42-day expiration back.' -ForegroundColor Yellow
    } else {
        $orig = Get-SecPolicyValues
        Write-WRLFile -Path $polBackup -Bytes ([Text.Encoding]::UTF8.GetBytes(($orig | ConvertTo-Json)))
    }
    $policyTouched = $true
    Set-RollingPolicy

    # ------------------------------------------------------------
    # 8. Initial state + scheduled task
    # ------------------------------------------------------------
    Write-Host ''
    Write-Host '8/9 Initial state and scheduled task' -ForegroundColor Cyan
    # Order matters if everything stops here: scripts, then state, then config. The state still knows the
    # previous account, which the task keeps handling until config.json is replaced.
    Copy-WRLScripts -From (Join-Path $stage 'src') -To (Join-Path $work 'src')
    $init = @{ User = $User; Password = $cur; Mode = 'INIT'; Updated = (Get-Date).ToString('o') }
    if ($prevState -and $prevState.User -and $prevState.User -ne $User) {
        $init.Previous = @{ User = [string]$prevState.User; Password = [string]$prevState.Password }
    }
    Save-State $init
    Write-WRLFile -Path (Join-Path $work 'config.json') -Bytes ([IO.File]::ReadAllBytes((Join-Path $stage 'config.json')))
    Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue

    if (-not $trusted) {
        # Windows refuses to rename a folder that holds an open file: only the mutex is kept.
        Exit-WRLExclusive $held -FileOnly
        $aside = '{0}.untrusted-{1}' -f $Root, (Get-Date).ToString('yyyyMMdd-HHmmss', [Globalization.CultureInfo]::InvariantCulture)
        for ($i = 1; Test-Path -LiteralPath $Root; $i++) {
            try { [IO.Directory]::Move($Root, $aside) }
            catch { if ($i -ge 5) { throw "Could not move $Root ($($_.Exception.Message)). Close the windows that show it, then run Setup\Install.cmd again." }; Start-Sleep -Seconds 1 }
        }
        try { Publish-WRLFolder -From $work -To $Root }
        catch {
            # The task would run whatever someone put there, as SYSTEM.
            if ($hasTask) { Unregister-ScheduledTask -TaskName 'win-roll-lock' -Confirm:$false -ErrorAction SilentlyContinue }
            throw "$($_.Exception.Message) For safety the scheduled task was removed: the password of '$User' no longer changes until Setup\Install.cmd succeeds."
        }
        $work = $Root; $trusted = $true
        Set-WRLRoot $Root
        Write-Host "   Old folder kept in $aside. Its scripts and account list were not reused." -ForegroundColor Yellow
    }

    $ps  = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $scr = Join-Path $Root 'src\Update-RollingPass.ps1'

    $q1raw = '<QueryList><Query Id="0" Path="System"><Select Path="System">*[System[Provider[@Name=''Microsoft-Windows-Power-Troubleshooter''] and EventID=1]]</Select></Query></QueryList>'
    $q2raw = '<QueryList><Query Id="0" Path="System"><Select Path="System">*[System[Provider[@Name=''Microsoft-Windows-Kernel-Power''] and EventID=107]]</Select></Query></QueryList>'
    $q3raw = '<QueryList><Query Id="0" Path="Microsoft-Windows-NetworkProfile/Operational"><Select Path="Microsoft-Windows-NetworkProfile/Operational">*[System[EventID=10000]]</Select></Query></QueryList>'
    $q4raw = '<QueryList><Query Id="0" Path="Microsoft-Windows-WLAN-AutoConfig/Operational"><Select Path="Microsoft-Windows-WLAN-AutoConfig/Operational">*[System[EventID=8001]]</Select></Query></QueryList>'

    # Fast startup (default on laptops) resumes a hibernated kernel: Windows does not fire BootTrigger then.
    # Kernel-Boot logs event 27 ("boot type") on every kind of start.
    $q5raw = '<QueryList><Query Id="0" Path="System"><Select Path="System">*[System[Provider[@Name=''Microsoft-Windows-Kernel-Boot''] and EventID=27]]</Select></Query></QueryList>'

    # The WLAN channel doesn't exist on machines without Wi-Fi: subscribing to it would make
    # Register-ScheduledTask fail ("The specified query is invalid").
    $hasWlanLog = [bool](Get-WinEvent -ListLog 'Microsoft-Windows-WLAN-AutoConfig/Operational' -ErrorAction SilentlyContinue)
    $q1 = [System.Security.SecurityElement]::Escape($q1raw)
    $q2 = [System.Security.SecurityElement]::Escape($q2raw)
    $q3 = [System.Security.SecurityElement]::Escape($q3raw)
    $q4 = [System.Security.SecurityElement]::Escape($q4raw)
    $q5 = [System.Security.SecurityElement]::Escape($q5raw)
    $psXml  = [System.Security.SecurityElement]::Escape($ps)
    $scrXml = [System.Security.SecurityElement]::Escape($scr)
    $wlanTrigger = if ($hasWlanLog) { "    <EventTrigger><Enabled>true</Enabled><Delay>PT5S</Delay><Subscription>$q4</Subscription></EventTrigger>" } else { '' }

    $xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>win-roll-lock : rolling password</Description></RegistrationInfo>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>

    <SessionStateChangeTrigger><Enabled>true</Enabled><StateChange>SessionLock</StateChange></SessionStateChangeTrigger>
    <SessionStateChangeTrigger><Enabled>true</Enabled><StateChange>ConsoleDisconnect</StateChange></SessionStateChangeTrigger>

    <LogonTrigger><Enabled>true</Enabled><Delay>PT30S</Delay></LogonTrigger>

    <CalendarTrigger>
      <Repetition>
        <Interval>PT15M</Interval>
        <Duration>P1D</Duration>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>
    </CalendarTrigger>

    <EventTrigger><Enabled>true</Enabled><Subscription>$q1</Subscription></EventTrigger>
    <EventTrigger><Enabled>true</Enabled><Subscription>$q2</Subscription></EventTrigger>
    <EventTrigger><Enabled>true</Enabled><Subscription>$q5</Subscription></EventTrigger>
    <EventTrigger><Enabled>true</Enabled><Delay>PT10S</Delay><Subscription>$q3</Subscription></EventTrigger>
$wlanTrigger
  </Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>Queue</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author"><Exec><Command>$psXml</Command><Arguments>-NoProfile -ExecutionPolicy Bypass -File "$scrXml"</Arguments></Exec></Actions>
</Task>
"@
    # The password may change as soon as the task exists: no automatic undo from here.
    Register-ScheduledTask -TaskName 'win-roll-lock' -Xml $xml -Force | Out-Null
    $taskRegistered = $true
    # The first run needs run.lock. The old mutex is kept until it is over, for runs of the previous version.
    Exit-WRLExclusive $held -FileOnly

    # ------------------------------------------------------------
    # 9. First run
    # ------------------------------------------------------------
    Write-Host ''
    Write-Host '9/9 First run' -ForegroundColor Cyan
    & $ps -NoProfile -ExecutionPolicy Bypass -File $scr
    $firstRunCode = $LASTEXITCODE
    Exit-WRLExclusive $held
    $logPath = Join-Path $Root 'log.txt'
    if (Test-Path $logPath) { Get-Content $logPath -Tail 5 -Encoding UTF8 }
    # Exit code 0 is not enough: Windows must really accept the code that was announced.
    $state   = Read-State
    $applied = $state -and $state.User -eq $User -and $state.Mode -ne 'INIT' -and $state.Password -and
               (Test-LocalCredential -User $User -Password ([string]$state.Password)) -ne $false
    if ($firstRunCode -ne 0 -or -not $applied) {
        Write-Host ''
        Write-Host "The first run did not confirm the new password (code $firstRunCode)." -ForegroundColor Red
        Write-Host "Do NOT lock or restart yet. Read $logPath, then run Setup\Install.cmd again or Setup\Uninstall.cmd." -ForegroundColor Red
        Write-RecoveryHelp
        Wait-BeforeExit 1
    }
    Write-Host "Done. Recovery account: $($rescue.Name). Test with Win+L before rebooting." -ForegroundColor Green
    Write-RecoveryHelp
    Wait-BeforeExit 0
}
catch {
    Write-Host ''
    Write-Host '============================================================' -ForegroundColor Red
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host '============================================================' -ForegroundColor Red
    Write-Host $_.ScriptStackTrace -ForegroundColor DarkRed

    if ($taskRegistered) {
        Exit-WRLExclusive $held
        Write-RecoveryHelp
    } elseif ($priorInstall) {
        # Under the same lock: put back the files that the existing task uses, exactly as they were.
        if ($undo) {
            try {
                foreach ($f in $undo.Keys) {
                    if ($null -ne $undo[$f]) { Write-WRLFile -Path $f -Bytes $undo[$f] }
                    elseif (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force }
                }
                Write-Host 'The existing installation was put back as it was: its scheduled task keeps working.' -ForegroundColor Yellow
            } catch {
                Write-Host "Could not put the existing installation back ($($_.Exception.Message)). Run Setup\Install.cmd again." -ForegroundColor Red
            }
        }
        Exit-WRLExclusive $held
        if (-not $trusted) { Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue }
        if ($createdNow.Count -gt 0) { Write-Host "Accounts created by this run and kept: $($createdNow -join ', ')." -ForegroundColor Yellow }
    } else {
        # Fresh install: the password was not touched. Undo what was done.
        if ($policyTouched) {
            try {
                $h = @{}
                $orig.Keys | ForEach-Object { $h[$_] = $orig[$_] }
                Set-SecPolicyValues $h
                Write-Host 'Security policy put back as it was.' -ForegroundColor Yellow
                Remove-Item (Join-Path $work 'policy_original.json'), (Join-Path $work 'state.dat') -Force -ErrorAction SilentlyContinue
            } catch {
                Write-Host "Could not restore the security policy ($($_.Exception.Message)): run Setup\Uninstall.cmd." -ForegroundColor Red
            }
        }
        Write-Host 'The password of the account was NOT changed.' -ForegroundColor Yellow
        if (-not $trusted) {
            Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
            if ($createdNow.Count -gt 0) { Write-Host "Accounts created by this run and kept: $($createdNow -join ', ')." -ForegroundColor Yellow }
        } elseif ($createdNow.Count -gt 0) {
            Write-Host "Accounts created by this run and kept: $($createdNow -join ', '). Setup\Uninstall.cmd can delete them." -ForegroundColor Yellow
        } elseif ($folder -and -not $policyTouched -and (Test-Path $Root) -and @(Get-ChildItem $Root -Force).Count -eq 0) {
            Remove-Item $Root -Force -ErrorAction SilentlyContinue
        }
    }
    Wait-BeforeExit 1
}
