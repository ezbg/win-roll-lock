# Uninstall.ps1 : removes win-roll-lock and restores a fixed password
# Self-elevates to administrator BEFORE anything else.
[CmdletBinding()]
param(
    [string]$Root = 'C:\ProgramData\win-roll-lock',
    [switch]$KeepFiles,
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
        '-File', $quotedSelf
        '-Root', ('"' + $Root.TrimEnd('\') + '"')
    )
    if ($KeepFiles) { $argsList += '-KeepFiles' }
    if ($NoPause)   { $argsList += '-NoPause' }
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

# Détecte la racine du dépôt quel que soit l'emplacement du script :
#  - Setup\Uninstall.ps1   → parent = racine du repo
#  - Uninstall.ps1 (racine) → $PSScriptRoot = racine du repo
$repoCandidates = @(
    (Split-Path $PSScriptRoot -Parent),
    $PSScriptRoot
)
$repo = $repoCandidates | Where-Object {
    $_ -and (Test-Path (Join-Path $_ 'src\Common.ps1'))
} | Select-Object -First 1

if (-not $repo) {
    Write-Host "Cannot find 'src\Common.ps1' next to the Setup folder. If you opened the ZIP, extract it completely first." -ForegroundColor Red
    Wait-BeforeExit 1
}

. (Join-Path $repo 'src\Common.ps1')
. (Join-Path $repo 'src\Security-Policy.ps1')
$Root = $Root.TrimEnd('\')
Set-WRLRoot $Root

function ConvertTo-Plain([SecureString]$s) {
    $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}

# Order: everything is asked first, then the fixed password is applied and verified, and only then is the
# task removed. The other way round, closing the window at the password prompt left an account stuck on
# its last daily code, with no task and no explanation.
$held          = $null
$task          = $null
$passwordDone  = $false
$rollUser      = ''

try {
    # ------------------------------------------------------------
    # 0. Pre-flight check: an interrupted install or a damaged config.json must still be removable
    # ------------------------------------------------------------
    Restore-WRLLeftover -Path $Root
    $trusted = (-not (Test-Path $Root)) -or
        (Get-WRLFolderTrust -Sddl (Get-Acl -LiteralPath $Root).Sddl -AdminSids (Get-WRLAdminSids)) -ne 'unsafe'
    $cfgPath     = Get-WRLPath 'config.json'
    $polPath     = Get-WRLPath 'policy_original.json'
    $createdPath = Get-WRLPath 'created_accounts.json'
    $task        = Get-ScheduledTask -TaskName 'win-roll-lock' -ErrorAction SilentlyContinue
    $created     = @(Read-WRLList $createdPath | Where-Object { Get-LocalUser -Name $_ -ErrorAction SilentlyContinue })

    if (-not $trusted) {
        Write-Host "$Root can be modified by a standard account: its list of created accounts is ignored." -ForegroundColor Yellow
        if ($created.Count -gt 0) { Write-Host "It names: $($created -join ', '). Delete them by hand if you do not need them." -ForegroundColor Yellow }
        $created = @()
    }

    if (-not $task -and $created.Count -eq 0 -and -not (Test-Path $cfgPath) -and -not (Test-Path $polPath) -and -not (Test-Path (Get-WRLPath 'state.dat'))) {
        Write-Host "No win-roll-lock installation found ($Root). Nothing to uninstall." -ForegroundColor Yellow
        Wait-BeforeExit 0
    }

    $state = Read-State
    if (Test-Path $cfgPath) {
        try { $rollUser = [string](Get-Content $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json).User }
        catch { Write-Host "config.json is damaged: $($_.Exception.Message)" -ForegroundColor Yellow }
    }
    if (-not $rollUser -and $state) { $rollUser = [string]$state.User }

    # The password was changed at least once? If the install stopped before that, there is nothing to replace.
    $rotated = [bool]$task -or ($state -and $state.Mode -notin 'INIT', 'FIXED')
    if (-not $rollUser -and $rotated) {
        do {
            $rollUser = (Read-Host 'Name of the account that has the rolling password (empty = skip)').Trim()
            $found = -not $rollUser -or (Get-LocalUser -Name $rollUser -ErrorAction SilentlyContinue)
            if (-not $found) { Write-Host 'No such local account.' -ForegroundColor Red }
        } while (-not $found)
    }

    # ------------------------------------------------------------
    # 1. Global confirmation
    # ------------------------------------------------------------
    Write-Host ''
    Write-Host '============================================================' -ForegroundColor Cyan
    Write-Host '  UNINSTALL win-roll-lock' -ForegroundColor Cyan
    Write-Host '============================================================' -ForegroundColor Cyan
    Write-Host ''
    Write-Host '  This will :' -ForegroundColor White
    if ($rollUser) { Write-Host "    - give the rolling account ($rollUser) a fixed password" -ForegroundColor Gray }
    Write-Host '    - remove the scheduled task' -ForegroundColor Gray
    Write-Host '    - clear the logon banner' -ForegroundColor Gray
    Write-Host '    - restore the original security policy' -ForegroundColor Gray
    Write-Host ''
    $confirm = Read-Host 'Proceed with uninstall? (Y/N)'
    if ($confirm -notmatch '^(y|yes|o|oui)$') {
        Write-Host 'Uninstall cancelled. Nothing was changed.' -ForegroundColor Yellow
        Wait-BeforeExit 0
    }

    # ------------------------------------------------------------
    # 2. Accounts created by the installer (question only, deleted at the end)
    # ------------------------------------------------------------
    $toDelete = @()
    if ($created.Count -gt 0) {
        Write-Host ''
        Write-Host 'Accounts created by win-roll-lock:' -ForegroundColor Cyan
        foreach ($name in $created) {
            $marker = if ($name -eq $rollUser) { ' (rolling account)' } else { '' }
            Write-Host "  - $name$marker"
        }
        Write-Host ''
        $ans = Read-Host 'Delete these accounts? (Y/N)'
        if ($ans -match '^(y|yes|o|oui)$') {
            foreach ($name in $created) {
                if ($name -eq $env:USERNAME) { Write-Host "  '$name' is kept (current session)." -ForegroundColor Yellow }
                else { $toDelete += $name }
            }
            # Never remove the last enabled local administrator of the machine.
            $admins = @(Get-LocalAdminNames | Where-Object {
                $u = Get-LocalUser -Name $_ -ErrorAction SilentlyContinue
                $u -and $u.Enabled
            })
            if (@($admins | Where-Object { $toDelete -notcontains $_ }).Count -eq 0) {
                $keep = @($toDelete | Where-Object { $admins -contains $_ })
                if ($keep.Count -gt 0) {
                    Write-Host "  Kept: $($keep -join ', ') (no other enabled local administrator would be left)." -ForegroundColor Yellow
                    $toDelete = @($toDelete | Where-Object { $keep -notcontains $_ })
                }
            }
        } else {
            Write-Host '  Accounts kept.' -ForegroundColor Yellow
        }
    }

    # ------------------------------------------------------------
    # 3. Fixed password (only if the rolling account stays)
    # ------------------------------------------------------------
    $needPassword = $rollUser -and $rotated -and ($toDelete -notcontains $rollUser) -and
                    (Get-LocalUser -Name $rollUser -ErrorAction SilentlyContinue)
    if ($needPassword) {
        Write-Host ''
        Write-Host "Set a FIXED password for '$rollUser' to replace the rolling one." -ForegroundColor Cyan
        Write-Host '(Leave empty to remove the password entirely.)' -ForegroundColor Gray
        Write-Host ''
        do {
            $p1 = ConvertTo-Plain (Read-Host "New FIXED password for $rollUser" -AsSecureString)
            $p2 = ConvertTo-Plain (Read-Host 'Confirm password' -AsSecureString)
            $same = $p1 -ceq $p2
            if (-not $same) { Write-Host 'Passwords do not match. Try again.' -ForegroundColor Red }
        } while (-not $same)
    }

    # ------------------------------------------------------------
    # 4. Lock the task out, apply the fixed password, then remove the task
    # ------------------------------------------------------------
    Write-Host ''
    Write-Host 'Do not close this window. If it is interrupted, run Setup\Uninstall.cmd again (until then the daily code may still be the valid one).' -ForegroundColor Yellow
    $held = Enter-WRLExclusive -Untrusted:(-not $trusted)

    if ($needPassword) {
        $known = @(Get-KnownPasswords -State (Read-State) -User $rollUser)
        $good  = @($known | Where-Object { (Test-LocalCredential -User $rollUser -Password $_) -eq $true })
        if ($good.Count -gt 0) { $known = @($good[0]) }
        # A task installed by the first version only knows one password: it gets the current scripts, in case it
        # has to take over again.
        if ($task -and $trusted -and -not (Select-String -Path (Get-WRLPath 'src\Common.ps1') -Pattern 'Get-KnownPasswords' -Quiet -ErrorAction SilentlyContinue)) {
            Copy-WRLScripts -From (Join-Path $repo 'src') -To (Get-WRLPath 'src')
        }
        # Written first: if this stops right after the change, the task still knows both passwords.
        try { Save-State @{ User = $rollUser; Password = $(if ($known.Count) { $known[0] } else { '' }); Pending = $p1; Mode = 'UNINSTALL'; Updated = (Get-Date).ToString('o') } } catch { }
        $how = Set-AccountPassword -User $rollUser -New $p1 -Old $known
        # An empty password cannot be checked this way (Windows refuses it for a network logon).
        if ($p1 -ne '' -and (Test-LocalCredential -User $rollUser -Password $p1) -eq $false -and -not (Test-AccountLocked -User $rollUser)) {
            throw "Windows does not accept the new password of '$rollUser'."
        }
        $passwordDone = $true
        # Known by the next run if this one is interrupted before the end.
        try { Save-State @{ User = $rollUser; Password = $p1; Mode = 'FIXED'; Updated = (Get-Date).ToString('o') } } catch { }
        if ($p1 -eq '') { Write-Host "Password removed (method $how)." -ForegroundColor Green }
        else            { Write-Host "Fixed password applied (method $how)." -ForegroundColor Green }
    } elseif ($rollUser -and -not $rotated) {
        Write-Host "The password of '$rollUser' was never changed by win-roll-lock: left as it is." -ForegroundColor Gray
    }

    if ($task) {
        Unregister-ScheduledTask -TaskName 'win-roll-lock' -Confirm:$false
        $task = $null
        Write-Host 'Scheduled task removed.'
    }
    # A run already waiting for the lock would put the daily code back once it is released: no config, no change.
    if (Test-Path $cfgPath) { Move-Item $cfgPath (Get-WRLPath 'config.removed.json') -Force }
    Set-LogonBanner -Text $null

    # ------------------------------------------------------------
    # 5. Original security policy (AFTER the fixed password: restoring
    #    complexity / minimum length first made a short password like 1234 fail)
    # ------------------------------------------------------------
    $orig = Read-WRLPolicyBackup $polPath
    if ($orig) {
        Set-SecPolicyValues $orig
        Write-Host 'Security policy restored.'
    } elseif ($rotated) {
        Set-SecPolicyValues @{ MaximumPasswordAge = 42 }
        Write-Host 'No usable backup found: expiration reset to 42 days.'
    }

    # ------------------------------------------------------------
    # 6. Created accounts
    # ------------------------------------------------------------
    foreach ($name in $toDelete) {
        try {
            Remove-LocalUser -Name $name
            Write-Host "  Account '$name' deleted." -ForegroundColor Green
        } catch {
            Write-Host "  Failed to delete '$name': $($_.Exception.Message)" -ForegroundColor Red
        }
    }

    # ------------------------------------------------------------
    # 7. Files
    # ------------------------------------------------------------
    Exit-WRLExclusive $held
    if (-not $KeepFiles -and (Test-Path $Root)) {
        for ($i = 0; $i -lt 3 -and (Test-Path $Root); $i++) {
            if ($i) { Start-Sleep -Seconds 1 }
            Remove-Item $Root -Recurse -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path $Root) { Write-Host "Folder $Root could not be fully removed: delete it by hand." -ForegroundColor Yellow }
        else { Write-Host "Folder $Root removed." }
    }

    Write-Host ''
    Write-Host 'Uninstall complete.' -ForegroundColor Green
    Wait-BeforeExit 0
}
catch {
    Write-Host ''
    Write-Host '============================================================' -ForegroundColor Red
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host '============================================================' -ForegroundColor Red
    Write-Host $_.ScriptStackTrace -ForegroundColor DarkRed

    Exit-WRLExclusive $held
    if ($passwordDone -and $task) {
        Write-Host "The fixed password of '$rollUser' was set, but the task is still there and will put the daily code back within 15 minutes. Run Setup\Uninstall.cmd again." -ForegroundColor Yellow
    } elseif ($passwordDone) {
        Write-Host "The fixed password of '$rollUser' is in place. Run Setup\Uninstall.cmd again to finish the cleanup." -ForegroundColor Yellow
    } elseif ($task) {
        Write-Host "The task is still active: '$rollUser' keeps its daily code. Run Setup\Uninstall.cmd again." -ForegroundColor Yellow
    }
    Wait-BeforeExit 1
}