# Run-Tests.ps1 : exercises the real scripts against a simulated Windows (accounts, policy, task).
# Nothing on the machine is touched. Needs PowerShell 7 (Windows or Linux): pwsh tests/Run-Tests.ps1
# What it cannot check: the real Windows APIs (ACL, ADSI, DPAPI, Task Scheduler, secedit).
[CmdletBinding()]
param(
    [string]$Source = '',      # another copy of the repository, to compare versions
    [switch]$EveryStep,        # stops the scripts at every step instead of one out of four (several minutes)
    [string]$WorkDir = (Join-Path ([IO.Path]::GetTempPath()) "wrl-tests-$PID")
)

$ErrorActionPreference = 'Stop'
$repo = if ($Source) { $Source } else { Split-Path $PSScriptRoot -Parent }
if (Test-Path $WorkDir) { throw "$WorkDir already exists: choose another -WorkDir." }
[void](New-Item -ItemType Directory $WorkDir)
$script:pass = 0; $script:fail = 0
function Check([string]$Name, $Cond) {
    if ($Cond) { $script:pass++; Write-Host "  ok    $Name" -ForegroundColor Green }
    else       { $script:fail++; Write-Host "  FAIL  $Name" -ForegroundColor Red }
}

# ---------------------------------------------------------------- 0. syntax
Write-Host 'Syntax'
Get-ChildItem $repo -Recurse -Filter *.ps1 | ForEach-Object {
    $err = $null; $tok = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$tok, [ref]$err)
    Check "parse $($_.Name)" ($err.Count -eq 0)
    # Windows PowerShell 5.1 has none of these
    $v7 = $tok | Where-Object { $_.Kind -in 'AndAnd', 'OrOr', 'QuestionQuestion', 'QuestionQuestionEquals', 'QuestionDot', 'QuestionMark' }
    $tern = $ast.FindAll({ $args[0].GetType().Name -in 'TernaryExpressionAst', 'PipelineChainAst' }, $true)
    if ($_.Name -ne 'Run-Tests.ps1') { Check "no PowerShell 7 syntax in $($_.Name)" (-not $v7 -and -not $tern) }
    # A .ps1 without BOM is read as ANSI by 5.1: accents are only acceptable in comments
    $bad = $tok | Where-Object { $_.Kind -ne 'Comment' -and $_.Text -match '[^\x00-\x7F]' }
    Check "no accent outside comments in $($_.Name)" (-not $bad)
}

# ---------------------------------------------------------------- simulated Windows
$mocks = @'
function Load { [IO.File]::ReadAllText($env:WRL_SIM) | ConvertFrom-Json -AsHashtable }
function Store($s) { Kill-Step; [IO.File]::WriteAllText($env:WRL_SIM, ($s | ConvertTo-Json -Depth 6)) }
function Kill-At($point) { if ($env:WRL_KILL -eq $point) { [Environment]::Exit(99) } }
function Fail-At($point) { if ($env:WRL_FAIL -eq $point) { throw "simulated failure: $point" } }
function Get-LocalUser { [CmdletBinding()] param($Name)
    $s = Load
    $r = foreach ($k in $s.users.Keys) { if (-not $Name -or $Name -eq $k) { [pscustomobject]@{ Name = $k; Enabled = $s.users[$k].enabled; PrincipalSource = 'Local'; SID = [pscustomobject]@{ Value = $s.users[$k].sid }; PasswordRequired = $true } } }
    if ($Name -and -not $r) { Write-Error "no user $Name"; return }
    $r }
function Plain($x) { [Net.NetworkCredential]::new('', $x).Password }
function New-LocalUser { param($Name, $Password, [switch]$PasswordNeverExpires, $Description)
    $s = Load; $s.users[$Name] = @{ sid = "S-1-5-21-1-2-3-$(2000 + $s.users.Count)"; pw = (Plain $Password); enabled = $true; admin = $false; inUsers = $false; locked = $false; lost = 0; fixed = $true }; Store $s; Kill-At 'New-LocalUser' }
function Remove-LocalUser { [CmdletBinding()] param($Name) $s = Load; $s.users.Remove([string]$Name); Store $s }
function Add-LocalGroupMember { param($SID, $Member)
    Fail-At "group-$SID"
    $s = Load; if ($SID -eq 'S-1-5-32-544') { $s.users[$Member].admin = $true } else { $s.users[$Member].inUsers = $true }; Store $s }
function Set-LocalUser { param($Name, $Password, $PasswordNeverExpires)
    if ($null -ne $Password) { $s = Load; $n = Plain $Password
        if ($s.policy.PasswordComplexity -ne 0 -and $n.Length -lt 8 -and $n -ne '') { throw 'password does not meet the policy' }
        if ($s.users[$Name].pw -cne $n) { $s.users[$Name].lost++ }   # saved passwords of the account destroyed
        $s.users[$Name].pw = $n; Store $s } }
function Get-LocalAdminNames { $s = Load; @($s.users.Keys | Where-Object { $s.users[$_].admin }) }
function Get-ScheduledTask { [CmdletBinding()] param($TaskName) $s = Load; if ($s.task) { [pscustomobject]@{ TaskName = $TaskName } } }
function Disable-ScheduledTask { [CmdletBinding()] param([Parameter(ValueFromPipeline)]$InputObject) process { $s = Load; $s.taskEnabled = $false; Store $s } }
function Enable-ScheduledTask { [CmdletBinding()] param($TaskName) $s = Load; $s.taskEnabled = $true; Store $s }
function Unregister-ScheduledTask { [CmdletBinding(SupportsShouldProcess)] param($TaskName) Kill-At 'Unregister'; Fail-At 'Unregister'; $s = Load; $s.task = $false; $s.taskEnabled = $false; Store $s }
function Register-ScheduledTask { param($TaskName, $Xml, [switch]$Force) Kill-At 'Register'; Fail-At 'Register'; [void][xml]$Xml; $s = Load; $s.task = $true; $s.taskEnabled = $true; Store $s; Kill-At 'Registered' }
function Get-CimInstance { if ($env:WRL_RUNNING -and (Test-Path $env:WRL_RUNNING)) { [pscustomobject]@{ CommandLine = 'x Update-RollingPass.ps1' } } }
function Get-WinEvent { }
function Get-BitLockerVolume { throw 'none' }
function dsregcmd { }
function secedit { }
function Get-SecPolicyValues { (Load).policy }
function Set-SecPolicyValues { param($Values) $s = Load; foreach ($k in $Values.Keys) { $s.policy[$k] = $Values[$k] }; Store $s; Kill-At 'policy'; Fail-At 'policy' }
# Rights are stored per folder (inode), so that they follow it when it is renamed
$SafeSddl = 'O:BAG:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
function Id($p) { if ($IsWindows) { [string](Get-Item $p).CreationTimeUtc.Ticks } else { [string](& stat -c %i $p) } }
function Set-Sddl($p, $sddl) { $s = Load; $s.acl[(Id $p)] = $sddl; Store $s }
function Get-Acl { param($LiteralPath) $s = Load; $v = $s.acl[(Id $LiteralPath)]
    [pscustomobject]@{ Sddl = $(if ($v) { $v } else { $SafeSddl }) } }
function icacls { if ("$args" -match '/inheritance') { Kill-Step; Set-Sddl $args[0] $SafeSddl } }
function New-WRLProtectedDirectory { param($Path) [void][IO.Directory]::CreateDirectory($Path); Set-Sddl $Path $SafeSddl; Kill-Step
    if ($env:WRL_RACE) { [void][IO.Directory]::CreateDirectory($env:WRL_RACE) } }
if (-not (Get-Command Set-WRLFolderRights -ErrorAction SilentlyContinue)) {   # versions before the random name
    function New-WRLSecureFolder { param($Path) if ($env:WRL_RACE) { [void][IO.Directory]::CreateDirectory($env:WRL_RACE) }
        if (-not (Test-Path $Path)) { [void][IO.Directory]::CreateDirectory($Path) }; Set-Sddl $Path $SafeSddl } }
function Get-LocalGroupMember { [CmdletBinding()] param($SID) $s = Load
    foreach ($k in $s.users.Keys) { if ($s.users[$k].admin) { [pscustomobject]@{ Name = "PC\$k"; SID = [pscustomobject]@{ Value = $s.users[$k].sid } } } } }
# Every write is a step: WRL_STEP=n stops the process dead right before the n-th one
function Kill-Step { if (-not $env:WRL_STEPS) { return }
    $n = 1 + [int][IO.File]::ReadAllText($env:WRL_STEPS); [IO.File]::WriteAllText($env:WRL_STEPS, "$n")
    if ($n -eq [int]$env:WRL_STEP) { [Environment]::Exit(99) } }
function Copy-Item { [CmdletBinding()] param($Path, $Destination, [switch]$Recurse, [switch]$Force) Kill-Step; Microsoft.PowerShell.Management\Copy-Item @PSBoundParameters; Kill-Step }
function Move-Item { [CmdletBinding()] param($Path, $Destination, $LiteralPath, [switch]$Force) Kill-Step; Microsoft.PowerShell.Management\Move-Item @PSBoundParameters; Kill-Step }
function Remove-Item { [CmdletBinding()] param($Path, $LiteralPath, [switch]$Recurse, [switch]$Force) Kill-Step; Microsoft.PowerShell.Management\Remove-Item @PSBoundParameters; Kill-Step }
# On 5.1, -Encoding UTF8 writes a BOM
function Set-Content { [CmdletBinding()] param([Parameter(Position = 0)]$Path, [Parameter(ValueFromPipeline)]$Value, $Encoding)
    begin { $l = @() } process { $l += $Value }
    end { Kill-Step; $e = if ("$Encoding" -eq 'UTF8') { 'utf8BOM' } else { 'ascii' }; Microsoft.PowerShell.Management\Set-Content -Path $Path -Value $l -Encoding $e } }
# Windows PowerShell 5.1 reads a file without BOM as ANSI unless told otherwise
function Get-Content { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath, [switch]$Raw, $Tail, $Encoding)
    if (-not $Encoding) { $PSBoundParameters.Encoding = [Text.Encoding]::Latin1 }   # a BOM still wins, as on 5.1
    Microsoft.PowerShell.Management\Get-Content @PSBoundParameters }
function Get-WRLCurrentSid { 'S-1-5-21-1-2-3-500' }
function Set-LogonBanner { param($Text) }
function Set-Date { param($Date) }
function Test-AccountLocked { param($User) (Load).users[$User].locked }
function Unlock-Account { param($User) $s = Load; $s.users[$User].locked = $false; Store $s }
function Test-LocalCredential { param($User, $Password) $u = (Load).users[$User]; (-not $u.locked) -and ($u.pw -ceq $Password) }
function Invoke-AdsiChangePassword { param($User, $Old, $New)
    $s = Load; $u = $s.users[$User]
    if ($u.locked) { throw 'account locked' }
    if ($u.pw -cne $Old) { throw 'wrong password' }
    $u.pw = $New; Store $s; Kill-At 'ChangePassword' }
function Get-NetworkTimeUtc { param($NtpServers, $SystemUtc, $MinYear) if ($env:WRL_NET -eq '1') { [pscustomobject]@{ Utc = [datetime]::UtcNow; Source = 'sim'; Confirmed = 'sim' } } }
function Read-Host { param($Prompt, [switch]$AsSecureString)
    if ($env:WRL_AUTO) {   # answers by question, whatever the path taken
        $a = switch -Regex ($Prompt) { "current 'sos'" { 'SosPass1!'; break } 'current' { 'OldPass1!'; break } 'FIXED|Confirm' { 'Fixed1!'; break } '^MasterCode' { '9999'; break } 'account number' { '1'; break } default { 'y'; break } }
        if ($AsSecureString) { $x = [Security.SecureString]::new(); $a.ToCharArray() | ForEach-Object { $x.AppendChar($_) }; return $x }
        return $a }
    $q = @([IO.File]::ReadAllLines($env:WRL_ANSWERS))
    if ($q.Count -eq 0) { Write-Host "NO ANSWER LEFT FOR: $Prompt"; [Environment]::Exit(98) }
    [IO.File]::WriteAllLines($env:WRL_ANSWERS, [string[]]@($q | Select-Object -Skip 1))
    $a = $q[0]; if ($a -eq '<empty>') { $a = '' }
    Write-Host "$Prompt : $a"
    if ($AsSecureString) { $x = [Security.SecureString]::new(); $a.ToCharArray() | ForEach-Object { $x.AppendChar($_) }; return $x }
    return $a }
'@
$spinner = @'
function Invoke-WithSpinner { param($ScriptBlock, $Arguments, $Message)
    if ($Arguments.Count -eq 2) { return ((Load).users[$Arguments[0]].pw -ne '') }
    return (Test-LocalCredential -User $Arguments[0] -Password $Arguments[1]) }
'@

# Puts a version of the scripts in the simulation (used twice to test an upgrade)
function Use-Repo([string]$d, [string]$From) {
    if (Test-Path "$d/repo") { Remove-Item "$d/repo" -Recurse -Force }
    [void](New-Item -ItemType Directory -Path "$d/repo/Setup" -Force)
    Copy-Item (Join-Path $From 'src') "$d/repo" -Recurse
    # Same code, with the Windows-only calls replaced at the end of each library
    $c = Get-Content "$d/repo/src/Common.ps1" -Raw
    $c = $c -replace '\[Security\.Cryptography\.ProtectedData\]::(Unprotect|Protect)\((\$\w+), \$null, \[Security\.Cryptography\.DataProtectionScope\]::LocalMachine\)', '$2'
    $c = $c -replace 'Add-Type -AssemblyName System\.Security\r?\n', "`n"
    # the first version calls ADSI inline
    $c = $c -replace '\$u = \[ADSI\]"WinNT[^"]*,user"', '$u = $null' -replace '\$u\.ChangePassword\(\$Old, \$New\)', 'Invoke-AdsiChangePassword -User $User -Old $Old -New $New'
    # atomic writes are steps too
    $c = $c -replace '(\[IO\.File\]::(Replace|Move)\(\$tmp)', 'Kill-Step; $1'
    $c = $c -replace '(\[IO\.Directory\]::Move\()', 'Kill-Step; $1'
    [IO.File]::WriteAllText("$d/repo/src/Common.ps1", "$c`n$mocks")
    foreach ($f in 'Time-Sync', 'Security-Policy') { Add-Content "$d/repo/src/$f.ps1" "`n$mocks" }
    foreach ($f in 'Install', 'Uninstall') {
        $t = Get-Content (Join-Path $From "Setup/$f.ps1") -Raw
        $i = $t.IndexOf('# 1. AUTO-ELEVATION'); $j = $t.IndexOf("`$ErrorActionPreference = 'Stop'")
        $t = $t.Substring(0, $i) + "`n" + $t.Substring($j)
        $t = $t.Replace('& $ps -NoProfile -ExecutionPolicy Bypass -File $scr', '& $scr')
        if ($f -eq 'Install') { $t = $t.Insert($t.IndexOf("`ntry {`n") + 1, "$spinner`n") }
        $t = $t -replace '(\[IO\.Directory\]::Move\()', 'Kill-Step; $1'
        [IO.File]::WriteAllText("$d/repo/Setup/$f.ps1", $t)
    }
}
function New-Sim {
    param([string]$Name, [hashtable]$Users, [string]$From = $repo)
    $d = Join-Path $WorkDir $Name
    if (Test-Path $d) { Remove-Item $d -Recurse -Force }
    [void](New-Item -ItemType Directory -Path "$d/repo/Setup" -Force)
    Use-Repo $d $From
    @{ users = $Users; acl = @{}; task = $false; taskEnabled = $false
       policy = @{ PasswordComplexity = 1; MinimumPasswordLength = 7; MaximumPasswordAge = 42; MinimumPasswordAge = 0; PasswordHistorySize = 24 } } |
        ConvertTo-Json -Depth 6 | Set-Content "$d/sim.json"
    return $d
}
$script:sid = 1000
function U($pw, [bool]$admin = $false) { $script:sid++; @{ sid = "S-1-5-21-1-2-3-$sid"; pw = $pw; enabled = $true; admin = $admin; inUsers = $true; locked = $false; lost = 0 } }
function Sim($d) { Get-Content "$d/sim.json" -Raw | ConvertFrom-Json -AsHashtable }
function SetSim($d, [scriptblock]$b) { $s = Sim $d; & $b $s; $s | ConvertTo-Json -Depth 6 | Set-Content "$d/sim.json" }

# Runs a script in its own process: 'Kill' stops it dead at that point, like a power cut or a closed window.
function Run {
    param([string]$Dir, [string]$Script, [string[]]$Answers = @(), [string]$Kill = '', [string]$Fail = '', [string]$Net = '1', [string[]]$More = @(), [int]$Step = 0, [switch]$Auto, [string]$Race = '')
    [IO.File]::WriteAllLines("$Dir/answers.txt", $Answers)
    $env:WRL_SIM = "$Dir/sim.json"; $env:WRL_ANSWERS = "$Dir/answers.txt"; $env:WRL_KILL = $Kill; $env:WRL_FAIL = $Fail; $env:WRL_NET = $Net; $env:WRL_AUTO = if ($Auto) { '1' } else { '' }; $env:WRL_RACE = $Race; $env:WRL_STEP = $Step; $env:WRL_STEPS = if ($Step) { "$Dir/steps" } else { '' }; if ($Step) { [IO.File]::WriteAllText("$Dir/steps", '0') }
    $env:USERNAME = 'arthur'; $env:COMPUTERNAME = 'PC'; if (-not $env:SystemRoot) { $env:SystemRoot = '/win' }
    $file = if ($Script -eq 'Task') { "$Dir/root/src/Update-RollingPass.ps1" } else { "$Dir/repo/Setup/$Script.ps1" }
    $extra = if ($Script -eq 'Task') { @() } else { @('-NoPause', '-Root', "$Dir/root") }
    $script:out = & (Get-Process -Id $PID).Path -NoProfile -File $file @extra @More 2>&1 | Out-String
    $script:code = $LASTEXITCODE
    $script:out | Add-Content "$Dir/output.log"
}
function Today { (Get-Date).ToString('ddMM', [Globalization.CultureInfo]::InvariantCulture) }

# master code, account 1 (arthur), recovery 1 (sos) + its password, current password, confirm (-Format given)
$freshF = @('9999', '1', '1', 'SosPass1!', 'OldPass1!', 'y')
function Users2 { @{ arthur = (U 'OldPass1!'); sos = (U 'SosPass1!' $true) } }

# ---------------------------------------------------------------- 1. install, rotation, uninstall
Write-Host 'Install then uninstall'
$d = New-Sim 'normal' (Users2)
Run $d Install $freshF -More '-Format', 'ddMM'
$s = Sim $d
Check 'install exits 0' ($code -eq 0)
Check "password is today's code" ($s.users.arthur.pw -eq (Today))
Check 'saved passwords kept (no admin reset)' ($s.users.arthur.lost -eq 0)
Check 'task registered, policy relaxed' ($s.taskEnabled -and $s.policy.PasswordComplexity -eq 0)
Check 'MasterCode absent from the log' (-not (Select-String -Path "$d/root/log.txt" -Pattern '9999' -Quiet))
Check 'no staging folder left' (-not (Test-Path "$d/root/staging"))
Run $d Uninstall @('y', 'short', 'short')
$s = Sim $d
Check 'uninstall exits 0, fixed password set' ($code -eq 0 -and $s.users.arthur.pw -ceq 'short')
Check 'saved passwords kept' ($s.users.arthur.lost -eq 0)
Check 'policy restored, task and folder gone' ($s.policy.PasswordComplexity -eq 1 -and -not $s.task -and -not (Test-Path "$d/root"))

# ---------------------------------------------------------------- 2. interrupted install
foreach ($k in 'policy', 'Register', 'Registered', 'ChangePassword') {
    Write-Host "Install killed at: $k"
    $d = New-Sim "kill-$k" (Users2)
    Run $d Install $freshF -Kill $k -More '-Format', 'ddMM'
    $s = Sim $d
    Check 'process was killed' ($code -eq 99)
    Check "password is the old one or today's code" ($s.users.arthur.pw -in 'OldPass1!', (Today))
    if ($k -in 'Registered', 'ChangePassword') {
        Run $d Task
        $s = Sim $d
        Check 'the task finishes the job without losing saved passwords' ($code -eq 0 -and $s.users.arthur.pw -eq (Today) -and $s.users.arthur.lost -eq 0)
    }
    Copy-Item $d "$d-un" -Recurse
    # killed before the state was saved: the current password is asked again
    Run $d Install $(if ($k -eq 'policy') { $freshF } else { @('9999', '1', '1', 'SosPass1!', 'y') }) -More '-Format', 'ddMM'
    $s = Sim $d
    Check 'running Install again repairs it' ($code -eq 0 -and $s.users.arthur.pw -eq (Today) -and $s.users.arthur.lost -eq 0)
    Run $d Uninstall @('y', 'Fixed1!', 'Fixed1!')
    Check 'the ORIGINAL policy is restored' ((Sim $d).policy.PasswordComplexity -eq 1)
    $rot = (Sim "$d-un").task
    Run "$d-un" Uninstall $(if ($rot) { @('y', 'Fixed1!', 'Fixed1!') } else { @('y') })
    $s = Sim "$d-un"
    Check 'running Uninstall instead also works' ($code -eq 0 -and $s.users.arthur.pw -ceq $(if ($rot) { 'Fixed1!' } else { 'OldPass1!' }) -and $s.policy.PasswordComplexity -eq 1)
}

# ---------------------------------------------------------------- 3. errors during install
foreach ($f in 'policy', 'Register') {
    Write-Host "Install error at: $f"
    $d = New-Sim "err-$f" (Users2)
    Run $d Install $freshF -Fail $f -More '-Format', 'ddMM'
    $s = Sim $d
    Check 'password untouched, no task, exit 1' ($code -eq 1 -and $s.users.arthur.pw -eq 'OldPass1!' -and -not $s.task)
    if ($f -eq 'Register') { Check 'policy rolled back' ($s.policy.PasswordComplexity -eq 1) }
}

# ---------------------------------------------------------------- 4. cancelled re-install
Write-Host 'Cancelled re-install'
$d = New-Sim 'cancel' @{ arthur = (U 'OldPass1!') }
# creates the recovery account 'sos' on the first install
Run $d Install @('9999', '1', '0', 'sos', 'SosPass1!', 'SosPass1!', 'OldPass1!', 'y') -More '-Format', 'ddMM'
Check 'first install ok, recovery is admin and member of Users' ($code -eq 0 -and (Sim $d).users.sos.admin -and (Sim $d).users.sos.inUsers)
$before = Get-Content "$d/root/config.json" -Raw
Run $d Install @('1111', '1', '1', 'SosPass1!', 'n') -More '-Format', 'MMdd'
$s = Sim $d
Check 'recovery account of the FIRST install still there' $s.users.ContainsKey('sos')
Check 'live config.json untouched' ((Get-Content "$d/root/config.json" -Raw) -eq $before)
Check 'task still enabled' $s.taskEnabled
Run $d Uninstall @('y', 'y', 'Fixed1!', 'Fixed1!')
Check 'last enabled admin is never deleted' ((Sim $d).users.ContainsKey('sos') -and $out -match 'no other enabled local administrator')

Write-Host 'Cancelled first install'
$d = New-Sim 'cancel1' @{ arthur = (U 'OldPass1!') }
Run $d Install @('9999', '1', '0', 'sos', 'SosPass1!', 'SosPass1!', 'OldPass1!', 'n') -More '-Format', 'ddMM'
$s = Sim $d
Check 'account created by this run removed, nothing left' (-not $s.users.ContainsKey('sos') -and -not (Test-Path "$d/root") -and $s.users.arthur.pw -eq 'OldPass1!')

# ---------------------------------------------------------------- 5. interrupted / failed uninstall
Write-Host 'Uninstall interrupted'
$d = New-Sim 'unkill' (Users2); Run $d Install $freshF -More '-Format', 'ddMM'
Run $d Uninstall @('y')          # window closed at the password prompt
$s = Sim $d
Check 'closed at the password prompt: still a working install' ($code -eq 98 -and $s.taskEnabled -and $s.users.arthur.pw -eq (Today))
Run $d Uninstall @('y', 'Fixed1!', 'Fixed1!') -Kill Unregister
$s = Sim $d
Check 'killed before the task removal: task still enabled' $s.taskEnabled
Run $d Task; $s = Sim $d
Check "and it puts today's code back without a reset" ($s.users.arthur.pw -eq (Today) -and $s.users.arthur.lost -eq 0)
Run $d Uninstall @('y', 'Fixed2!', 'Fixed2!')
$s = Sim $d
Check 'second run finishes' ($code -eq 0 -and $s.users.arthur.pw -ceq 'Fixed2!' -and $s.users.arthur.lost -eq 0 -and -not $s.task)

Write-Host 'Damaged config.json'
$d = New-Sim 'badcfg' (Users2); Run $d Install $freshF -More '-Format', 'ddMM'
Set-Content "$d/root/config.json" '{ "User": "art'
Run $d Uninstall @('y', 'Fixed1!', 'fixed1!', 'Fixed1!', 'Fixed1!')
Check 'uninstall still works, case difference refused' ($code -eq 0 -and (Sim $d).users.arthur.pw -ceq 'Fixed1!')

# ---------------------------------------------------------------- 6. rotation edge cases
Write-Host 'Rotation'
$d = New-Sim 'rot' (Users2); Run $d Install $freshF -More '-Format', 'ddMM'
function SetState($d, $h) { [IO.File]::WriteAllText("$d/root/state.dat", ($h | ConvertTo-Json)) }
SetSim $d { param($s) $s.users.arthur.pw = '0101'; $s.users.arthur.locked = $true }
SetState $d @{ User = 'arthur'; Password = '0101'; Mode = 'SYNC' }
Run $d Task; $s = Sim $d
Check 'account locked by wrong guesses at midnight: new code, saved passwords kept' ($s.users.arthur.pw -eq (Today) -and $s.users.arthur.lost -eq 0)
SetSim $d { param($s) $s.users.arthur.locked = $true }
Run $d Task
Check 'locked while up to date: not mistaken for a wrong code' ((Sim $d).users.arthur.locked -and $code -eq 0)
SetSim $d { param($s) $s.users.arthur.locked = $false; $s.users.arthur.pw = '0201' }
SetState $d @{ User = 'arthur'; Password = '0101'; Pending = '0201'; Mode = 'SYNC' }
Run $d Task; $s = Sim $d
Check 'PC turned off mid-change the day before: no reset needed' ($s.users.arthur.pw -eq (Today) -and $s.users.arthur.lost -eq 0)
[IO.File]::WriteAllText("$d/root/last_known_time.txt", '2090-01-01T00:00:00.0000000Z')
Remove-Item "$d/root/last_sync.txt" -ErrorAction SilentlyContinue
Run $d Task -Net '0'
Check 'clock behind the last known time and offline: MasterCode' ((Sim $d).users.arthur.pw -eq '9999')
Run $d Task -Net '1'
Check "back online: today's code again" ((Sim $d).users.arthur.pw -eq (Today))
$held = [IO.File]::Open("$d/root/run.lock", 'OpenOrCreate', 'ReadWrite', 'None')
SetSim $d { param($s) $s.users.arthur.pw = 'x' }
. (Join-Path $repo 'src/Common.ps1')
Set-WRLRoot "$d/root"
Check 'lock held by another run: gives up after the delay' ($null -eq (Enter-WRLLock -TimeoutMs 500))
$held.Dispose()
Run $d Task
Check 'lock released: taken again' ((Sim $d).users.arthur.pw -eq (Today))

# ---------------------------------------------------------------- 7. pure functions
Write-Host 'Functions'
. (Join-Path $repo 'src/Common.ps1'); . (Join-Path $repo 'src/Time-Sync.ps1')
Set-StrictMode -Off
$ok = 'O:BAG:S-1-5-21-1-2-3-513D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
Check 'SDDL: protected folder accepted' (Test-WRLSddl $ok)
Check 'SDDL: inherited rights refused' (-not (Test-WRLSddl 'O:BAG:BAD:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'))
Check 'SDDL: Users ACE refused' (-not (Test-WRLSddl 'O:BAG:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)'))
Check 'SDDL: owned by a standard user refused' (-not (Test-WRLSddl 'O:S-1-5-21-1-2-3-1002G:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'))
Check 'SDDL: no DACL refused' (-not (Test-WRLSddl 'O:BAG:BAD:NO_ACCESS_CONTROL'))
foreach ($cu in 'fr-FR', 'en-US', 'ar-SA', 'th-TH', 'fa-IR') {
    [Globalization.CultureInfo]::CurrentCulture = $cu
    Check "code does not depend on the culture ($cu)" ((Get-RollingPassword ([datetime]'2026-10-04') 'ddMM') -ceq '0410')
}
[Globalization.CultureInfo]::CurrentCulture = 'en-US'
$pk = New-Object byte[] 48; $pk[0] = 0x24; $pk[1] = 0
Check 'NTP refusal (stratum 0) rejected' ($null -eq (ConvertFrom-NtpPacket $pk))
$dec = Resolve-TimeDecision -SystemUtc ([datetime]'2020-01-01') -LastKnownUtc $null -MinYear 2026
Check 'dead CMOS without history: fallback' ($dec.Mode -eq 'FALLBACK')
$l = Join-Path $WorkDir 'list.json'
Write-WRLList -Path $l -Items 'a', 'b'
Check 'account list round trip' ((@(Read-WRLList $l) -join '|') -eq 'a|b')
function ConvertFrom-Json { param([Parameter(ValueFromPipeline)]$InputObject) process { Microsoft.PowerShell.Utility\ConvertFrom-Json $InputObject -NoEnumerate } }
Check 'account list as 5.1 reads it (array as one object)' (@(Read-WRLList $l).Count -eq 2)
Remove-Item function:ConvertFrom-Json

# ---------------------------------------------------------------- 8. rights of the folder
function Acl($d, $extra = '', $owner = 'BA') { SetSim $d { param($s)
    $id = if ($IsWindows) { [string](Get-Item "$d/root").CreationTimeUtc.Ticks } else { [string](& stat -c %i "$d/root") }
    $s.acl[$id] = "O:${owner}G:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)$extra" } }
$re = @('9999', '1', '1', 'SosPass1!')
$admin2 = { @{ arthur = (U 'OldPass1!' $true); sos = (U 'SosPass1!' $true) } }

Write-Host 'Explorer "Continue" gave the admin account full control'
foreach ($end in 'n', 'y') {
    $d = New-Sim "continue-$end" (& $admin2); Run $d Install $freshF -More '-Format', 'ddMM'
    Acl $d "(A;OICI;FA;;;$((Sim $d).users.arthur.sid))"
    Run $d Install ($re + $end) -More '-Format', 'ddMM'
    Check "re-install answered '$end': folder not moved" (@(Get-ChildItem $d | Where-Object { $_.Name -like 'root.*' }).Count -eq 0)
    Run $d Task
    Check 'the task still works' ($code -eq 0 -and (Sim $d).users.arthur.pw -eq (Today))
    Run $d Uninstall @('y', 'Fixed1!', 'Fixed1!')
    Check 'original policy restored at uninstall' ((Sim $d).policy.PasswordComplexity -eq 1 -and (Sim $d).policy.MinimumPasswordLength -eq 7)
}
Write-Host 'A standard account can write in the folder'
$d = New-Sim 'unsafe' (Users2); Run $d Install $freshF -More '-Format', 'ddMM'
Acl $d "(A;OICI;FA;;;$((Sim $d).users.arthur.sid))"
[IO.File]::WriteAllText("$d/root/src/Evil.ps1", 'evil')
Run $d Install ($re + 'n') -More '-Format', 'ddMM'
Check 'cancelled: nothing moved' (@(Get-ChildItem $d | Where-Object { $_.Name -like 'root.*' }).Count -eq 0 -and (Test-Path "$d/root/src/Evil.ps1"))
Run $d Task
Check 'cancelled: the task still works' ($code -eq 0)
Run $d Install ($re + 'y') -More '-Format', 'ddMM'
Check 'confirmed: folder replaced, no script reused' ($code -eq 0 -and -not (Test-Path "$d/root/src/Evil.ps1") -and @(Get-ChildItem $d -Filter 'root.untrusted-*').Count -eq 1)
Check 'known code reused, saved passwords kept' ((Sim $d).users.arthur.lost -eq 0)
Run $d Uninstall @('y', 'Fixed1!', 'Fixed1!')
Check 'original policy restored at uninstall' ((Sim $d).policy.PasswordComplexity -eq 1)
$d = New-Sim 'unsafe2' (Users2); Run $d Install $freshF -More '-Format', 'ddMM'
Acl $d '(A;OICI;FA;;;BU)'
[IO.File]::WriteAllText("$d/root/policy_original.json", '{"PasswordComplexity":0,"MinimumPasswordLength":-5}')
Run $d Install ($re + 'y') -More '-Format', 'ddMM'
Check 'impossible policy values are not reused' ($code -eq 0 -and -not (Test-Path "$d/root/policy_original.json"))
$d = New-Sim 'planted' (Users2)
[void](New-Item -ItemType Directory "$d/root"); [IO.File]::WriteAllText("$d/root/policy_original.json", '{"PasswordComplexity":0}')
Acl $d '(A;OICI;FA;;;BU)' 'S-1-5-21-1-2-3-1002'
Run $d Install $freshF -More '-Format', 'ddMM'
Check 'folder planted before the first install: replaced, real policy saved' ($code -eq 0 -and (Get-Content "$d/root/policy_original.json" -Raw) -match '"PasswordComplexity":\s*1')
$d = New-Sim 'race' (Users2)
Run $d Install $freshF -Race "$d/root" -More '-Format', 'ddMM'
Check 'folder recreated by someone else during the creation: refused' ($code -eq 1 -and @(Get-ChildItem "$d/root").Count -eq 0 -and -not (Sim $d).task)
if (Get-Command Get-WRLFolderTrust -ErrorAction SilentlyContinue) {
    $t = { param($sddl) Get-WRLFolderTrust -Sddl $sddl -AdminSids 'S-1-5-21-9-9-9-1001' }
    $b = 'G:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    Check 'rights: normal' ((& $t "O:BA$b") -eq 'ok')
    Check 'rights: admin account added' ((& $t "O:BA$b(A;OICI;FA;;;S-1-5-21-9-9-9-1001)") -eq 'repair')
    Check 'rights: standard account, read only' ((& $t "O:BA$b(A;OICI;0x1200a9;;;S-1-5-21-9-9-9-1002)") -eq 'repair')
    foreach ($r in 'FA', '0x1301bf', 'FW', 'WD', 'DC', 'GA') { Check "rights: standard account, $r" ((& $t "O:BA$b(A;OICI;$r;;;S-1-5-21-9-9-9-1002)") -eq 'unsafe') }
    Check 'rights: default ProgramData' ((& $t 'O:BAG:BAD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIIOID;GA;;;CO)(A;OICIID;0x1200a9;;;BU)(A;CIID;DCLCRPCR;;;BU)') -eq 'unsafe')
    Check 'rights: standard owner' ((& $t "O:S-1-5-21-9-9-9-1002$b") -eq 'unsafe')
}

# ---------------------------------------------------------------- 9. failed re-install for another account
foreach ($f in 'policy', 'Register') {
    Write-Host "Re-install for another account, error at: $f"
    $d = New-Sim "other-$f" @{ arthur = (U 'OldPass1!'); bob = (U 'BobPass1!'); sos = (U 'SosPass1!' $true) }
    Run $d Install @('9999', '1', '1', 'SosPass1!', 'OldPass1!', 'y') -More '-Format', 'ddMM'
    $cfg = [IO.File]::ReadAllText("$d/root/config.json")
    [IO.File]::AppendAllText("$d/root/src/Update-RollingPass.ps1", "`n# previous version")
    Run $d Install @('9999', 'y', '1', 'SosPass1!', 'BobPass1!', 'y') -Fail $f -More '-Format', 'ddMM', '-User', 'bob'
    Check 'config and scripts put back' ($code -eq 1 -and [IO.File]::ReadAllText("$d/root/config.json") -eq $cfg -and [IO.File]::ReadAllText("$d/root/src/Update-RollingPass.ps1") -match '# previous version')
    SetSim $d { param($s) $s.users.arthur.pw = '0101' }
    if (-not ((Get-Content "$d/root/state.dat" -Raw) -match '"User":"arthur"')) { Check 'state put back' $false } else { SetState $d @{ User = 'arthur'; Password = '0101'; Mode = 'SYNC' } }
    Run $d Task; $s = Sim $d
    Check 'the task keeps handling the first account, the other one is untouched' ($s.taskEnabled -and $s.users.arthur.pw -eq (Today) -and $s.users.arthur.lost -eq 0 -and $s.users.bob.pw -ceq 'BobPass1!')
}

# ---------------------------------------------------------------- 10. accents
Write-Host 'Accents, with 5.1 file encodings'
$helene = "H$([char]0xE9)l$([char]0xE8)ne"
$d = New-Sim 'accent' @{ arthur = (U 'OldPass1!'); sos = (U 'SosPass1!' $true) }
Run $d Install @('9999', '1', '0', $helene, 'SosPass1!', 'SosPass1!', 'OldPass1!', 'y') -More '-Format', 'ddMM'
Check 'install ok' ($code -eq 0 -and (Sim $d).users.ContainsKey($helene))
Run $d Uninstall @('y', 'y', 'Fixed1!', 'Fixed1!')
Check 'created account found again and deleted' ($code -eq 0 -and -not (Sim $d).users.ContainsKey($helene))
$bad = Get-ChildItem (Join-Path $repo 'src'), (Join-Path $repo 'Setup') -Filter *.ps1 | Select-String 'Get-Content ' | Where-Object { $_.Line -notmatch '-Encoding UTF8' -and $_.Filename -ne 'Security-Policy.ps1' }
Check 'every Get-Content names its encoding' (-not $bad)

# ---------------------------------------------------------------- 11. upgrade from the first published version
$old = Join-Path $WorkDir 'v1'; $v1 = '3e11c7319dadb789d467771c56f5d5226356369a'
[void](New-Item -ItemType Directory "$old/src", "$old/Setup" -Force)
foreach ($f in 'src/Common.ps1', 'src/Security-Policy.ps1', 'src/Time-Sync.ps1', 'src/Update-RollingPass.ps1', 'Setup/Install.ps1', 'Setup/Uninstall.ps1') {
    $t = & git -C $PSScriptRoot show "${v1}:$f" 2>$null
    if ($LASTEXITCODE -eq 0) { [IO.File]::WriteAllLines("$old/$f", [string[]]$t) } else { $old = '' ; break }
}
function New-Old($name) {
    $d = New-Sim $name (Users2) -From $old
    Run $d Install $freshF -More '-Format', 'ddMM'
    if ($code -ne 0 -or (Sim $d).users.arthur.pw -ne (Today)) { Check "$name : previous version installs in the simulation" $false }
    Use-Repo $d $repo
    return $d
}
if (-not $old) { Write-Host 'Upgrade tests skipped: the git history is not available (shallow clone).' -ForegroundColor Yellow }
else {
    Write-Host 'Upgrade from the previous version'
    $d = New-Old 'upgrade'
    # a run of the previous version is in progress: it holds its own mutex
    $env:WRL_RUNNING = "$d/running"; Set-Content $env:WRL_RUNNING 'x'
    $p = Start-Process (Get-Process -Id $PID).Path -PassThru -ArgumentList '-NoProfile', '-Command', "`$m=[Threading.Mutex]::new(`$true,'Global\win-roll-lock');[IO.File]::WriteAllText('$d/held','x');Start-Sleep 6;[IO.File]::Delete('$d/running');[IO.File]::WriteAllText('$d/freed','x');`$m.ReleaseMutex()"
    while (-not (Test-Path "$d/held")) { Start-Sleep -Milliseconds 100 }
    Run $d Install ($re + 'y') -More '-Format', 'ddMM' -Fail 'x'
    $w = (Get-Item "$d/root/src/Update-RollingPass.ps1").LastWriteTimeUtc
    $p.WaitForExit()
    Check 'waits for the running previous version before replacing its scripts' ($code -eq 0 -and $w -ge (Get-Item "$d/freed").LastWriteTimeUtc)
    $s = Sim $d
    Check 'upgraded, no reset' ($s.users.arthur.pw -eq (Today) -and $s.users.arthur.lost -eq 0 -and $s.taskEnabled -and (Select-String "$d/root/src/Update-RollingPass.ps1" -Pattern 'Enter-WRLLock' -Quiet))
    Run $d Uninstall @('y', 'Fixed1!', 'Fixed1!')
    Check 'then uninstalls, original policy back' ((Sim $d).policy.PasswordComplexity -eq 1 -and -not (Test-Path "$d/root"))
    $env:WRL_RUNNING = ''
}

# ---------------------------------------------------------------- 12. stopped dead at every step
# After each stop: if the task exists it must be enabled and apply today's code by itself, without any reset;
# otherwise the old password is still valid. Running Install or Uninstall again must always finish the job.
function Test-EveryStep([string]$Name, [string]$Script, [scriptblock]$Prepare) {
    Write-Host "Stopped at every step: $Name"
    $base = & $Prepare
    $probe = "$base-probe"; Copy-Item $base $probe -Recurse
    if (Test-Path "$base/root") { Move-Acl $base $probe }
    Run $probe $Script -Auto -Step 99999 -More $(if ($Script -eq 'Install') { @('-Format', 'ddMM') } else { @() })
    $total = [int](Get-Content "$probe/steps"); $bad = @(); $n = 0
    if ($code -ne 0) { $bad += "without any stop: exit $code" }
    for ($i = 1; $i -le $total; $i += $(if ($EveryStep) { 1 } else { 4 })) {
        $n++
        $d = "$base-$i"; Copy-Item $base $d -Recurse
        if (Test-Path "$base/root") { Move-Acl $base $d }
        Run $d $Script -Auto -Step $i -More $(if ($Script -eq 'Install') { @('-Format', 'ddMM') } else { @() })
        if ($code -ne 99) { $bad += "step $i : not stopped ($code)"; continue }
        $said = $out; $s = Sim $d
        if ($s.task) {
            if (-not $s.taskEnabled) { $bad += "step $i : task left disabled" }
            if (Test-Path "$d/root/src/Update-RollingPass.ps1") {
                # the day has changed since the last run
                Run $d Task; $s = Sim $d
                if ($code -ne 0 -or $s.users.arthur.pw -cne (Today)) {
                    if ($Script -ne 'Uninstall' -or $s.users.arthur.pw -cne 'Fixed1!') { $bad += "step $i : the task does not apply the code ($code)" }
                }
            } elseif ($said -notmatch 'run Setup\\Install.cmd again') { $bad += "step $i : no script and no explanation" }
        } elseif ($s.users.arthur.pw -cnotin 'OldPass1!', 'Fixed1!') { $bad += "step $i : no task and an unexpected password" }
        if ($s.users.arthur.lost) { $bad += "step $i : password reset" }
        foreach ($again in $(if ($Script -eq 'Install') { 'Install', 'Uninstall' } else { 'Uninstall' })) {
            Run $d $again -Auto -More $(if ($again -eq 'Install') { @('-Format', 'ddMM') } else { @() })
            $s = Sim $d
            if ($code -ne 0) { $bad += "step $i : $again again fails ($code)" }
            if ($s.users.arthur.lost) { $bad += "step $i : password reset by $again" }
            if ($again -eq 'Install' -and ($s.users.arthur.pw -cne (Today) -or -not $s.taskEnabled)) { $bad += "step $i : $again again does not repair" }
            if ($again -eq 'Uninstall' -and ($s.task -or $s.policy.PasswordComplexity -ne 1 -or $s.users.arthur.pw -cne 'Fixed1!')) { $bad += "step $i : $again again does not finish" }
        }
        if ($bad.Count -eq 0) { Remove-Item $d -Recurse -Force }
    }
    $bad | Select-Object -First 12 | ForEach-Object { Write-Host "        $_" -ForegroundColor Red }
    Check "$n stops out of $total steps, $($bad.Count) problem(s)" ($bad.Count -eq 0)
}
# A copied folder has another identity: carry its simulated rights over
function Move-Acl($from, $to) {
    if ($IsWindows) { $src = [string](Get-Item "$from/root").CreationTimeUtc.Ticks; $dst = [string](Get-Item "$to/root").CreationTimeUtc.Ticks }
    else { $src = [string](& stat -c %i "$from/root"); $dst = [string](& stat -c %i "$to/root") }
    SetSim $to { param($s) if ($s.acl -and $s.acl[$src]) { $s.acl[$dst] = $s.acl[$src] } }
}
function Yesterday($d) { SetSim $d { param($s) $s.users.arthur.pw = '0101' }; SetState $d @{ User = 'arthur'; Password = '0101'; Mode = 'SYNC' }; return $d }
Test-EveryStep 'first install' 'Install' { New-Sim 's-first' (Users2) }
Test-EveryStep 're-install, account added to the rights by Explorer' 'Install' { $d = New-Sim 's-re' (& $admin2); Run $d Install $freshF -More '-Format', 'ddMM'; Acl $d "(A;OICI;FA;;;$((Sim $d).users.arthur.sid))"; Yesterday $d }
Test-EveryStep 're-install over an unsafe folder' 'Install' { $d = New-Sim 's-unsafe' (Users2); Run $d Install $freshF -More '-Format', 'ddMM'; Acl $d '(A;OICI;FA;;;BU)'; Yesterday $d }
Test-EveryStep 'uninstall' 'Uninstall' { $d = New-Sim 's-un' (Users2); Run $d Install $freshF -More '-Format', 'ddMM'; Yesterday $d }
if ($old) {
    Test-EveryStep 'upgrade from the previous version' 'Install' { Yesterday (New-Old 's-up') }
    Test-EveryStep 'uninstall of the previous version' 'Uninstall' { Yesterday (New-Old 's-unold') }
}

Write-Host 'Folder with your own files'
$d = New-Sim 'foreign' (Users2)
[void](New-Item -ItemType Directory "$d/root"); Set-Content "$d/root/thesis.docx" 'x'
Run $d Install $freshF -More '-Format', 'ddMM'
Check '-Root on a folder with your files: refused, files intact' ($code -eq 1 -and (Test-Path "$d/root/thesis.docx"))

Write-Host ''
Write-Host "$script:pass passed, $script:fail failed" -ForegroundColor $(if ($script:fail) { 'Red' } else { 'Green' })
if (-not $script:fail) { Remove-Item $WorkDir -Recurse -Force -ErrorAction SilentlyContinue }
exit $(if ($script:fail) { 1 } else { 0 })
