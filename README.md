<div align="center">
  <picture><source media="(max-width: 600px)" srcset="assets/readme/banner-mobile.svg"><img src="assets/readme/banner.svg" alt="win-roll-lock: A Windows password that changes every day, by itself" width="100%"></picture>
</div>

<br>

<p align="center">
  <picture><img src="assets/readme/step-1.svg" alt="1. Run Install.cmd, In the Setup folder" width="260"></picture>
  <picture><img src="assets/readme/step-2.svg" alt="2. Pick an account, Local accounts only" width="260"></picture>
  <picture><img src="assets/readme/step-3.svg" alt="3. Test with Win + L, Before any reboot" width="260"></picture>
</p>

<p align="center">
  <picture><img src="assets/readme/preview.svg" alt="Animated preview: win-roll-lock" width="440"></picture>
</p>

Your password becomes the date of the day: `0410` on October 4th, or `1004` in the United States. No server, no hardware, and it works offline.

## How secure is it?

**Anyone who knows this tool is installed can guess your password**: there are only 366 possible codes. It stops someone who saw you type yesterday’s code, not someone who knows the principle.

It is weaker than a long fixed password. If Remote Desktop or file sharing is on, the same code opens them too: turn them off, or do not use this tool on that account. For real protection, use a long password, Windows Hello and BitLocker.

You can put a fixed secret in front of the date. The password then becomes `something0410`:

```powershell
Setup\Install.cmd -Prefix "something"
```

## Install

**Before you start**, keep a second local administrator with a fixed password, and save your BitLocker recovery key.

This tool is in beta: try it in a virtual machine first if you can.

1. Double-click `Setup\Install.cmd` and accept the administrator request.
2. Choose a **MasterCode**, the backup code used if the PC clock breaks.
3. Pick a local account. Microsoft accounts are not supported.
4. Check the password shown for today, then confirm. Nothing changes before this.
5. Test with `Win + L` right away, before any reboot.

> **Write the MasterCode and the recovery account password on paper.** If you lose both, you can be locked out of your PC.

## Locked out?

1. The code of the day (`ddMM` or `MMdd`, as chosen at install).
2. The code of the **day before**: the task may not have run yet since midnight. Wait a few seconds and try again too.
3. The **MasterCode**, if the logon banner says that the clock is wrong.
4. If the install was interrupted: your previous password.
5. The **recovery account**: sign in with it, run `Setup\Uninstall.cmd` and set a new fixed password. By hand, in an administrator PowerShell: `Set-LocalUser -Name <account> -Password (Read-Host -AsSecureString)`. This last command erases the passwords saved in the account (browsers, Credential Manager).

After 10 wrong tries Windows locks the account for 10 minutes (Windows 11 default). Wait, the code itself is not affected.

## Uninstall

Double-click `Setup\Uninstall.cmd`. It sets a fixed password, removes the daily task and restores your Windows security settings.

## More

<details>
<summary><b>What is the MasterCode?</b></summary>
<br>

A **fixed fallback password** used **only** when the system clock is broken **and** the machine is offline.

| Situation | Password used |
|---|---|
| Normal day | Day + month, or month + day (auto-detected from your country), ex: `0410` |
| Clock corrupted + offline | **MasterCode**: ex: `1234` |

The MasterCode is **never** valid when the clock is fine. It's a safety net, not a backdoor.

</details>

<details>
<summary><b>Requirements</b></summary>
<br>

- Windows 10 / 11 · Server 2019+
- A **local** Windows account (Microsoft accounts are **not** supported)
- An active second local administrator with a fixed password
- BitLocker: save the recovery key beforehand

</details>

<details>
<summary><b>What the installer does, step by step</b></summary>
<br>

The script will:

1. Ask for admin rights (UAC popup)
2. Show a short explanation of the **MasterCode** and ask you to pick one
3. Let you **pick a local account** from a menu (or create a new one)
4. Verify everything, show the **target password for today**, and ask for confirmation
5. Set up the scheduled task and apply the password, then check that Windows accepts it

Nothing is changed before you confirm the target password in step 4 (except the accounts you chose to create, and the password of the recovery account if you asked for a new one). If the installer fails before the task exists, it puts the security policy back and your password is unchanged. If it is cut later (window closed, power loss), run `Install.cmd` again, or `Uninstall.cmd` to go back.

> ⚠️ **Note down the MasterCode** and the **recovery account password** somewhere offline, they are your way back in if anything goes wrong.

> 💡 **Test with `Win + L`** right after install, **before** any reboot.

</details>

<details>
<summary><b>When the password changes, online and offline</b></summary>
<br>

The scheduled task fires on **10 triggers** (9 without Wi-Fi):

| Trigger | What it catches |
|---|---|
| `BootTrigger` | Cold boot |
| `SessionStateChangeTrigger`, SessionLock | Lock (`Win+L`): the code is refreshed for the next unlock |
| `SessionStateChangeTrigger`, ConsoleDisconnect | Switch user / disconnect |
| `LogonTrigger` | Any user logon |
| `CalendarTrigger` + `Repetition` (every 15 min) | Baseline, guarantees a refresh at most 15 min after midnight |
| `EventTrigger`, Power-Troubleshooter / EventID 1 | Wake from sleep / Modern Standby (no delay) |
| `EventTrigger`, Kernel-Power / EventID 107 | Legacy sleep resume (no delay) |
| `EventTrigger` (Kernel-Boot / EventID 27) | Start with *fast startup*, where Windows does not fire `BootTrigger` |
| `EventTrigger`, NetworkProfile / EventID 10000 | Network profile change |
| `EventTrigger`, WLAN-AutoConfig / EventID 8001 | Wi-Fi reconnection (only added if the machine has Wi-Fi) |

**Local first, network second.** On every run the code is computed from the local clock and applied *immediately*, then the network check runs. After waking the laptop the right code is in place within a couple of seconds, instead of waiting on NTP / HTTP timeouts. If the code is refused right after opening the lid, wait 3 seconds and retry.

### Offline behavior

No network? The password still rotates, it's computed from **the local system clock**, not from the network. NTP / HTTP is only used to *validate* that the clock hasn't been tampered with or reset.

| Situation | Mode | Password used | Banner |
|---|---|---|---|
| Online, clock OK | `SYNC` | Day/month from network-corrected time | none |
| Network check skipped (cache < 30 min) | `CACHED` | Day/month from local time ✅ | none |
| Offline, clock OK, network check < 24 h ago | `OFFLINE_OK` | Day/month from local time ✅ | none |
| Offline, clock OK, no network check for 24 h | `OFFLINE_OK` | Day/month from local time ✅ | "date not verified since …" |
| Offline **and** clock rolled back (dead CMOS) | `FALLBACK` | **MasterCode** | "use the MasterCode" |
| Clock rolled back but online | `SYNC` | Real date, clock fixed | none |

**Network time is never trusted blindly.** A network time is used only if it matches the local clock (±2 min), or if **two independent sources agree** (±1 min). NTP replies that are refusals or unsynchronised ("Kiss-o'-Death", stratum 0, zero timestamp) are rejected. Before v1.1 such a reply was read as 1 January 1900: password `0101` and Windows clock set to 1900.

A network cache (`last_sync.txt`) limits NTP queries to once every 30 minutes, so the 15-minute repetition doesn't hammer public time servers. The cache is ignored when the local clock looks wrong.

**The state is only saved once the new password is verified.** If Windows refuses it (or the password was changed by hand), the next run fixes it instead of believing it is up to date.

**Saved passwords are protected.** The task changes the password with the old one, so browser passwords and Credential Manager keep working. An admin reset, which would erase them, is the last resort. The state file records both the old and the new code before each change, so a power cut in the middle does not force a reset, and an account locked by wrong guesses is unlocked at the next code change.

</details>

<details>
<summary><b>Files created on your PC</b></summary>
<br>

Everything lives in `C:\ProgramData\win-roll-lock\`. Only SYSTEM and administrators can open it, from its creation: the task runs these scripts as SYSTEM. If a standard account can modify that folder, the installer replaces it once you confirm; no script from it is reused.

> 💡 To read `log.txt`, use an administrator PowerShell rather than *Continue* in Explorer: Explorer adds your own account to the permissions of the folder. Running `Install.cmd` again puts them back.

| File | Purpose |
|---|---|
| `config.json` | Settings (account, format, MasterCode **in clear text**, NTP servers) |
| `state.dat` | Encrypted state (machine DPAPI), last applied password |
| `last_known_time.txt` | Last known-valid UTC instant (guards against clock rollback) |
| `last_sync.txt` | Timestamp of the last successful network sync (NTP cache) |
| `created_accounts.json` | Accounts created by the installer (offered for removal at uninstall) |
| `policy_original.json` | Backup of the local security policy, restored at uninstall |
| `log.txt` | Rolling log (auto-rotated at 512 KB), never contains a password |
| `run.lock` | Prevents two runs at the same time |
| `src\` | Scripts run by the scheduled task |

Plus a **scheduled task** named `win-roll-lock`, running under `SYSTEM`.

</details>

<details>
<summary><b>Uninstall details</b></summary>
<br>

> **Just double-click `Setup\Uninstall.cmd`**: nothing else to do.

The script will:

1. Ask for confirmation, then whether to delete the accounts it created (never the last enabled administrator)
2. Ask for a fixed password (if the account stays) and apply it
3. Remove the scheduled task, only once the fixed password is in place (until then the task stays active, so the daily code remains valid if the window is closed)
4. Restore the original security policy (from the backup made at install), *after* the fixed password so a short one is still accepted
5. Delete the accounts you agreed to delete, then its files

If it is interrupted, run it again. It also works after an incomplete install or with a damaged `config.json`.

Use `-KeepFiles` if you want to preserve `C:\ProgramData\win-roll-lock\` for inspection.

</details>

<details>
<summary><b>Limitations</b></summary>
<br>

- **The code is guessable** by anyone who knows the principle (see [How secure is it?](#how-secure-is-it))
- **Local account only** (no Microsoft / Azure AD)
- **Windows Hello** stays separate, use the **Password** option at the logon screen
- A BIOS clock running **ahead** without network can't be detected
- Password complexity and minimum length are disabled **machine-wide** while installed (required for `ddMM`-style passwords)
- HTTP time fallback temporarily bypasses TLS certificate validation (documented in `Time-Sync.ps1`); a time from it is only used when confirmed by the clock or a second source
- Doesn't protect against a malicious admin
- In Safe Mode the task does not run: the password is the last code applied

</details>

<details>
<summary><b>Tests</b></summary>
<br>

The time logic (NTP decoding, clock-rollback detection, password format) is pure and covered by [Pester](https://pester.dev) tests:

```powershell
Install-Module Pester -MinimumVersion 5.5 -Scope CurrentUser -SkipPublisherCheck
Invoke-Pester -Path .\tests -Output Detailed
```

CI runs PSScriptAnalyzer and the tests on Windows PowerShell 5.1 for every push and pull request. The tests never touch the network, the clock or any account.

The whole scripts are also run against a **simulated Windows** with PowerShell 7, on any OS:

```powershell
pwsh tests/Run-Tests.ps1
```

It covers a normal install, an interruption at each step, a cancelled re-install, an interrupted uninstall, a locked account and a wrong clock. `-EveryStep` also stops the scripts dead at every single write, then checks that the task still applies the right code and that running the script again finishes the job. It touches nothing on the machine, and does not cover the real Windows APIs (permissions, account changes, Task Scheduler): test those in a VM.

</details>

---

<div align="center">
  <sub>Found a bug or have an idea? <a href="https://github.com/ezbg/win-roll-lock/issues">Open an issue</a> · <a href="https://github.com/ezbg/win-roll-lock/actions/workflows/ci.yml">Test status</a></sub>
</div>
