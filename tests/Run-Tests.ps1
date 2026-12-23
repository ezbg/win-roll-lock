# Run-Tests.ps1 : exercises the real scripts against a simulated Windows (accounts, policy, task).
# Nothing on the machine is touched. Needs PowerShell 7 (Windows or Linux): pwsh tests/Run-Tests.ps1
# What it cannot check: the real Windows APIs (ACL, ADSI, DPAPI, Task Scheduler, secedit).
[CmdletBinding()]
param([string]$WorkDir = (Join-Path ([IO.Path]::GetTempPath()) "wrl-tests-$PID"))

$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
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
function Load { Get-Content $env:WRL_SIM -Raw | ConvertFrom-Json -AsHashtable }
function Store($s) { [IO.File]::WriteAllText($env:WRL_SIM, ($s | ConvertTo-Json -Depth 6)) }
function Kill-At($point) { if ($env:WRL_KILL -eq $point) { [Environment]::Exit(99) } }
function Fail-At($point) { if ($env:WRL_FAIL -eq $point) { throw "simulated failure: $point" } }
function Get-LocalUser { [CmdletBinding()] param($Name)
    $s = Load
    $r = foreach ($k in $s.users.Keys) { if (-not $Name -or $Name -eq $k) { [pscustomobject]@{ Name = $k; Enabled = $s.users[$k].enabled; PrincipalSource = 'Local'; PasswordRequired = $true } } }
    if ($Name -and -not $r) { Write-Error "no user $Name"; return }
    $r }
function Plain($x) { [Net.NetworkCredential]::new('', $x).Password }
function New-LocalUser { param($Name, $Password, [switch]$PasswordNeverExpires, $Description)
    $s = Load; $s.users[$Name] = @{ pw = (Plain $Password); enabled = $true; admin = $false; inUsers = $false; locked = $false; lost = 0; fixed = $true }; Store $s; Kill-At 'New-LocalUser' }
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
function Get-CimInstance { }
function Get-WinEvent { }
function Get-BitLockerVolume { throw 'none' }
function dsregcmd { }
function secedit { }
function Get-SecPolicyValues { (Load).policy }
function Set-SecPolicyValues { param($Values) $s = Load; foreach ($k in $Values.Keys) { $s.policy[$k] = $Values[$k] }; Store $s; Kill-At 'policy'; Fail-At 'policy' }
function New-WRLSecureFolder { param($Path) if (-not (Test-Path $Path)) { [void][IO.Directory]::CreateDirectory($Path) } }
function Get-WRLCurrentSid { 'S-1-5-21-1-2-3-1001' }
function Get-Acl { param($LiteralPath) [pscustomobject]@{ Sddl = $(if ($env:WRL_SDDL) { $env:WRL_SDDL } else { 'O:BAG:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' }) } }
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
    $q = @(Get-Content $env:WRL_ANSWERS)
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

function New-Sim {
    param([string]$Name, [hashtable]$Users)
    $d = Join-Path $WorkDir $Name
    if (Test-Path $d) { Remove-Item $d -Recurse -Force }
    [void](New-Item -ItemType Directory -Path "$d/repo/Setup" -Force)
    Copy-Item (Join-Path $repo 'src') "$d/repo" -Recurse
    # Same code, with the Windows-only calls replaced at the end of each library
    $c = Get-Content "$d/repo/src/Common.ps1" -Raw
    $c = $c -replace '\[Security\.Cryptography\.ProtectedData\]::(Unprotect|Protect)\((\$\w+), \$null, \[Security\.Cryptography\.DataProtectionScope\]::LocalMachine\)', '$2'
    $c = $c -replace 'Add-Type -AssemblyName System\.Security\r?\n', "`n"
    [IO.File]::WriteAllText("$d/repo/src/Common.ps1", "$c`n$mocks")
    foreach ($f in 'Time-Sync', 'Security-Policy') { Add-Content "$d/repo/src/$f.ps1" "`n$mocks" }
    foreach ($f in 'Install', 'Uninstall') {
        $t = Get-Content (Join-Path $repo "Setup/$f.ps1") -Raw
        $i = $t.IndexOf('# 1. AUTO-ELEVATION'); $j = $t.IndexOf("`$ErrorActionPreference = 'Stop'")
        $t = $t.Substring(0, $i) + "`n" + $t.Substring($j)
        $t = $t.Replace('& $ps -NoProfile -ExecutionPolicy Bypass -File $scr', '& $scr')
        if ($f -eq 'Install') { $t = $t.Replace('$rescue         = $null', "$spinner`n`$rescue = `$null") }
        [IO.File]::WriteAllText("$d/repo/Setup/$f.ps1", $t)
    }
    @{ users = $Users; task = $false; taskEnabled = $false
       policy = @{ PasswordComplexity = 1; MinimumPasswordLength = 7; MaximumPasswordAge = 42; MinimumPasswordAge = 0; PasswordHistorySize = 24 } } |
        ConvertTo-Json -Depth 6 | Set-Content "$d/sim.json"
    return $d
}
function U($pw, [bool]$admin = $false) { @{ pw = $pw; enabled = $true; admin = $admin; inUsers = $true; locked = $false; lost = 0 } }
function Sim($d) { Get-Content "$d/sim.json" -Raw | ConvertFrom-Json -AsHashtable }
function SetSim($d, [scriptblock]$b) { $s = Sim $d; & $b $s; $s | ConvertTo-Json -Depth 6 | Set-Content "$d/sim.json" }

# Runs a script in its own process: 'Kill' stops it dead at that point, like a power cut or a closed window.
function Run {
    param([string]$Dir, [string]$Script, [string[]]$Answers = @(), [string]$Kill = '', [string]$Fail = '', [string]$Net = '1', [string]$Sddl = '', [string[]]$More = @())
    [IO.File]::WriteAllLines("$Dir/answers.txt", $Answers)
    $env:WRL_SIM = "$Dir/sim.json"; $env:WRL_ANSWERS = "$Dir/answers.txt"; $env:WRL_KILL = $Kill; $env:WRL_FAIL = $Fail; $env:WRL_NET = $Net; $env:WRL_SDDL = $Sddl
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
Check 'killed before the task removal: fixed password in place, task disabled' ($s.users.arthur.pw -ceq 'Fixed1!' -and -not $s.taskEnabled)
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

Write-Host 'Unsafe folder prepared by another account'
$d = New-Sim 'planted' (Users2)
[void](New-Item -ItemType Directory "$d/root"); Set-Content "$d/root/policy_original.json" '{}'
Run $d Install $freshF -Sddl 'O:S-1-5-21-1-2-3-1002G:BAD:AI(A;OICI;FA;;;BU)' -More '-Format', 'ddMM'
Check 'moved aside, not reused' (@(Get-ChildItem $d -Filter 'root.untrusted-*').Count -eq 1)
$d = New-Sim 'foreign' (Users2)
[void](New-Item -ItemType Directory "$d/root"); Set-Content "$d/root/thesis.docx" 'x'
Run $d Install $freshF -More '-Format', 'ddMM'
Check '-Root on a folder with your files: refused, files intact' ($code -eq 1 -and (Test-Path "$d/root/thesis.docx"))

Write-Host ''
Write-Host "$script:pass passed, $script:fail failed" -ForegroundColor $(if ($script:fail) { 'Red' } else { 'Green' })
if (-not $script:fail) { Remove-Item $WorkDir -Recurse -Force -ErrorAction SilentlyContinue }
exit $(if ($script:fail) { 1 } else { 0 })
