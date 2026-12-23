# Migration bugs & patches

Research notes (Microsoft Support, SetupDiag, FlyOOBE issues, forums) and what this tool does.

| Symptom / code | Typical cause | Patch in this project |
|----------------|---------------|------------------------|
| FlyOOBE needs .NET 4.0.30319 on Win10 1511 | Modern GUI / framework | **Pure Python EXE** (no .NET 4.x, no PowerShell) |
| "This PC can't run Windows 11" on Win10 | Appraiser / MoSetup | LabConfig + MoSetup + HwReqChk + `/product server` |
| 24H2 still blocks after old registry hacks | HwReqChk | `HwReqChkVars` MULTI_SZ spoof + AppCompat purge |
| Direct 1511 → Win11 fails | Obsolete servicing stack | Intermediate **Win10 22H2** then Win11 |
| Win11 needs GPT/UEFI | MBR legacy | `mbr2gpt /allowFullOS` + shrink/WinRE prep |
| `The PC must use UEFI firmware (Legacy BIOS isn't supported)` | KB5143468 / KB5142933: Legacy BIOS boot components removed in Jan 2027 Insider and post-26H2 Windows 11. Bypass tools cannot restore them. 24H2–26H2 stay unaffected | UEFI-capable: MBR2GPT then switch CSM/Legacy to UEFI. Legacy-only BIOS: optional OpenDuet+OpenCore bridge. Otherwise stay on 26H2/25H2/24H2 |
| High `svchost.exe` CPU, slow sign-in, `KeyPreGenTask` `0x80090010` / `0x80090030` | Microsoft known issue after KB5132061 / KB5132059 and later: no TPM or certain third-party vTPM. TPM bypasses do not add a TPM | `Get-Tpm`; enable TPM 2.0 if firmware supports it. If not, 24H2–26H2: Microsoft Support for business. 26H1: documented KIR Group Policy |
| Startup `0xC0000428` after December 2026 hotpatch | KB5144098: limited enterprise hotpatch devices; Windows cannot verify signatures of certain hotpatched startup drivers after KB5135659 / KB5143587 / KB5143900 | Install OOB hotpatch KB5144098 (26300/26200/26100.10191). Not a BCD rewrite and not a GA pin change |
| `0xC1900101` / SECOND_BOOT | Drivers, AV, backup filters, USB | Detect blockers, stop AV services, clear mapped drives, filter audit |
| `0xC1900208` | Incompatible app | Software pattern warnings |
| `0x80070070` | Disk full | Temp cleanup, hibernation off, space gate |
| `0x8007001F` | Bad device | Disconnect guidance, PNP problem enum |
| `0x800F081F` | Component store | DISM CheckHealth/ScanHealth hook |
| `0xC1900107` | Stale `$WINDOWS.~BT` | Auto cleanup before retry |
| Keep apps greyed out | Edition/language mismatch | Locale→Fido language mapping + log warning |
| Mapped drives / `IOCTL_STORAGE_QUERY_PROPERTY 0x32` | Network drives | `net use * /delete` |
| Legacy Logitech Gaming Software | Filter drivers | Detect + warn |
| Acronis / Macrium / EaseUS filters | SafeOS rollback | Detect + warn; stop related services when possible |
| Stale WU appraiser cache | Soft blocks | Clear appraiser XML/SDB + MoSetup logs |
| BitLocker during mbr2gpt | Code 6 | Suspend BitLocker |
| We couldn't update the system reserved partition / Impossible de mettre a jour la partition reservee | ESP or System Reserved too small / full | Auto cleanup (fonts, OEM) + new 512 MB boot partition via shrink C: + bcdboot (`--cli --srp`) |
| SafeOS fail mount `winre.wim` (`0xC1420121` / `0x800704DB`) | Missing WIMMount / 3rd-party minifilter | Recreate `WIMMount` if driver present; `fltmc` audit; stop AV/VPN/encryption services |
| Feature update stuck "reboot pending" / `0xC1900107` | Leftover `~BT` + RebootPending markers | Wipe `$WINDOWS.~BT` / `$Windows.~WS`; detect CBS/WU reboot keys; warn |
| WinRE disabled blocks updates | `reagentc` disabled / broken recovery | `reagentc /info` + `/enable` |
| Upgrade fails after VeraCrypt decrypt (`0xC190012E`) | Leftover `SetupConfig.ini` ReflectDrivers | Rename Default user WSUS `SetupConfig.ini` |
| VPN / encryption filters | TAP/WFP/minifilter | Soft detect Nord/OpenVPN/WireGuard/AnyConnect/VeraCrypt + fltmc hints |
| `0xC190020E` / low space | Disk full | Hibernate off, temp cleanup, pagefile managed, 12 GB gate |
| Problem devices / `0x80070490` | Bad PnP drivers | `pnputil /enum-devices /problem` warn |
| USB storage during setup | External disks | Warn to unplug removable drives |
| Component store (`0x800F081F`) | Corruption | DISM `/CheckHealth` (warn only) |
| Win11 x64 + 32-bit Boot Manager on ESP | Stale `bootia32` / wrong PE after repairs | Detect PE machine of `bootmgfw.efi`; `bcdboot` rewrite + `bootx64.efi` |
| Win11 on IA32-only UEFI (Atom tablets) | Firmware bitness must match OS for native UEFI | **Hybrid**: CSMWrap IA32 → SeaBIOS → BIOS bootmgr → Win x64 (`--cli --hybrid`) |
| 32-bit Windows + 64-bit CPU | Architecture change not inplace | Max Win10 22H2 x86 keep-apps; Win11 = clean install x64 (via hybrid if IA32 UEFI) |
| `0xC1900208` CompatData / Appraiser | Blocking apps `BlockMigration=True` | Parse CompatData/Appraiser XML and list blockers |
| `DuplicateUserProfileFailure` | Broken/duplicate ProfileList SIDs | Detect missing profile paths + duplicate ProfileImagePath |
| SafeMode / AuditMode hardblock | SetupDiag | Detect SafeBoot Option + AuditBoot/ImageState |
| VHDHardblock | OS on VHD | Detect virtual/VHD system volume |
| `0x80070002` / `0x80240034` / `0x80070422` | WU cache / services | Soft reset SoftwareDistribution + catroot2; start wuauserv/BITS |
| `0x800F0922` / dirty volume | Disk errors / SRP | Dirty-bit check + schedule `chkdsk /F`; SRP enlarge |
| Offline Files / CSC | MIG interference | Stop `CscService` during prep |
| Secondary disks `0x80070002-0x20009` | Extra fixed disks confuse Setup | Warn to disconnect non-system disks |
| CrowdStrike / more EDR | SafeOS driver rollback | Expand service stop list + software detect |
| Long Users paths | InstallPathTooLong / MIG | Warn on extreme path lengths |
| Driver DU during setup | Outdated NIC/storage drivers | Win11 setup uses `/dynamicupdate enable` |
| ESP still too tight (24H2/25H2) | Padding requirement | `EspPaddingPercent=0` registry workaround + SRP enlarge |
| `setup.exe /product server` blocked (newer Setup) | Microsoft patched root setup.exe path | Prefer **setupprep.exe**; media Appraiser neutralize when server flag insufficient |
| Language mismatch ISO vs OS | setupprep "not compatible with the Windows version" | Locale→Fido mapping + `setup_recovery` language hint |
| `0xC1900101-0x20017` SafeOS BOOT | RST/NVMe, VeraCrypt/BitLocker alt, CrowdStrike | Panther recovery map + BitLocker suspend + EDR stop |
| `0xC1900101-0x30018` first boot | AV/NIC/GPU filters | Recovery map + stop_risky_services |
| Vista inplace | No MS-supported path | Best-effort gate + docs (`MAGIC_ALLOW_VISTA`) |
| Exotic editions (N/SL/LTSC/Embedded) | Edition change hardblock | Warnings in `legacy_os.detect_exotic_edition` |
| `0x800f0805` / CBS invalid package | Orphan Server language packs | DISM audit + remove orphan `Server-LanguagePack` |
| No undo after failed prep | Risky changes | System Restore point before patch/upgrade |
| CBS / WinSxS bloat | Component store | `StartComponentCleanup` (+ optional `--patch-deep` RestoreHealth/SFC) |
| SysMain / Spooler / Search churn | SafeOS instability | Temporarily stop during prep |
| Support / handoff | Need clear next steps | `SupportGuide.txt` + checklist on Desktop |

## Dangerous environment variables

| Variable | Effect | Risk |
|----------|--------|------|
| `MAGIC_SRP_CONTINUE=1` | Continue One-Click after ESP/SRP fix failed | **High** — may leave unbootable firmware path; only if restore verified |
| `MAGIC_BLOCK_VISTA=1` | Hard-stop Vista hosts | Low (safer default for labs) |
| `MAGIC_ALLOW_VISTA=1` | Acknowledge Vista best-effort | Med (still no MS support) |
| `MAGIC_UNINSTALL_ALLOWLIST=1` | Extra uninstall guidance for LGS / Daemon Tools | Low |
| `MAGIC_LP_DRY_RUN=1` | Audit Server LPs without DISM remove | None |
| `MAGIC_STATS=1` | Local counters in `local-stats.json` (no network) | None |

## Patch / Enrich / Support mode

Without launching an ISO:

```text
Win11MagicUpgrade.exe --cli --install-patches  # INSTALL all preventive patches (persistent)
Win11MagicUpgrade.exe --cli --patch            # preventives + runtime remediation + support pack
Win11MagicUpgrade.exe --cli --patch-deep       # + DISM RestoreHealth + SFC
```

### Preventive (persistent) vs runtime remediation

| Layer | What | When |
|-------|------|------|
| **Preventive pack** | Durable registry (LabConfig, MoSetup, HwReqChk, EspPaddingPercent, AllowOSUpgrade, LongPaths, …), service start types, pagefile/hibernate, WIMMount registration, AppCompat tree purge | Installed on the PC; survives reboot. Marker: `HKLM\SOFTWARE\Win11MagicUpgrade\PreventivePackInstalled` |
| **Runtime remediation** | Stop AV/VPN filters, clear `$WINDOWS.~BT`, mapped drives, Soft WU reset, fltmc audit, SRP cleanup hooks, etc. | Runs before each upgrade / `--patch` |

One-Click always installs the preventive pack **then** applies runtime remediations before the ISO chain.

### Intelligent compatibility engine (v1.7+)

| Layer | Action |
|-------|--------|
| **Assess** | Detect TPM / Secure Boot / RAM / SSE4.2 gaps. A missing TPM is still bypassed for Setup. After November 2026 updates, a PC with no TPM or certain third-party vTPM can hit Microsoft's KeyPreGenTask known issue (`0x80090010` / `0x80090030`); see `docs/ERROR_REFERENCE.md` |
| **LabConfig + MoSetup** | All Bypass* (TPM/SB/RAM/Storage/CPU/Disk/NIC/Memory) + AllowUpgradesWithUnsupportedTPMOrCPU |
| **HwReqChkVars** | Expanded MULTI_SZ spoof (TPM/SB/RAM/NVMe/SSD/CPU/DX/WDDM/VBS/HVCI…) |
| **AppCompat purge** | CompatMarkers / Shared / TargetVersion / Appraiser / TelemetryController |
| **CompatData** | Rewrite `BlockMigration=True` → False in cached XML (0xC1900208) |
| **Media Appraiser** | Writable Setup stage + neutralize `appraiserres.dll` (Rufus-class; helps when `/product server` is blocked on 25H2) |
| **SetupConfig.ini** | `Compat=IgnoreWarning` + DynamicUpdate (system + media) |
| **Setup args** | `/product server` + `/compat IgnoreWarning` for Win11 |
| **OOBE** | BypassNRO |
| **Hard limit** | No SSE4.2/POPCNT → chain targets Win10 22H2 keep-apps (cannot spoof CPU ISA) |

Inventory: `%LOCALAPPDATA%\Win11MagicUpgrade\compat-engine.json`

### Flyby11 / FlyOOBE parity

| Flyby11 / FlyOOBE | This project |
|-------------------|--------------|
| `setupprep.exe /Product Server` | Same (prefer `setupprep.exe`) |
| Experimental `/Compat IgnoreWarning /MigrateDrivers All` | Always on for Win11 |
| Fido ISO download | `iso.py` (urllib, no PowerShell) |
| LabConfig via unattend on media | `sources\$OEM$\$$\Panther\unattend.xml` |
| BypassNRO | Registry + unattend specialize |
| MoSetup AllowUpgrades… | Yes |
| HwReqChkVars (24H2+) | Expanded set |
| POPCNT hard limit warning | Chain → Win10 22H2 keep-apps |

Complementary (beyond Flyby11 classic): media Appraiser neutralize, full LabConfig set, CompatData soften, preventive pack, ESP/SRP, MBR→GPT, RunOnce chain, autonomy remediations.

### Stability hardening (v1.8+)

| Guard | Detail |
|-------|--------|
| Resume-safe | Never delete live `$WINDOWS.~BT` during `--resume` / active Setup |
| Chain index | Setup failure does **not** advance ChainIndex; RunOnce cleared |
| ESP expand | Idempotent — no repeated C: shrink; expand failure sets `ok=False` |
| Reboot loop | Pending reboot auto-reboot runs once (`PendingRebootHandled`) |
| Disk offline | Skipped if system disk unknown |
| Setup launch | Non-blocking (no multi-hour GUI freeze); early exit codes checked |
| Timeouts | diskpart / sc / bcdboot helpers use timeouts |
| State file | Atomic write via `.tmp` + replace |

| Behavior | Detail |
|----------|--------|
| Auto-elevate | No Yes/No admin dialog |
| Quiet Setup | `/quiet /showoobe none` by default |
| Auto remediations | Unload risky fltmc filters, disable problem PnP, dismount USB, offline secondary disks |
| Auto deep heal | DISM RestoreHealth + SFC when CheckHealth reports corruption |
| Auto reboot | Pending reboot / after MBR2GPT → `shutdown /r` + RunOnce `--cli --resume` |
| Fail-fast | MBR/SRP/hybrid hard failures stop the chain (no silent continue) |
| Confirmation | Disabled; set env `MAGIC_CONFIRM=1` to re-enable GUI confirm |

Inventory files: `%LOCALAPPDATA%\Win11MagicUpgrade\installed-preventive-patches.json` and `preventive-patches.reg`.

GUI: **One-Click (autonomous)** or **Patch / Enrich**. Writes `SupportGuide.txt` + `MigrationReport.txt` (Desktop copies).

## Boot Manager / UEFI bitness (smart)

Windows native UEFI boot requires **firmware bitness == OS bitness**. The app:

1. Mounts ESP and reads PE machine type of `bootmgfw.efi` / `bootx64.efi` / `bootia32.efi`  
2. If **OS is x64** but ESP still has **32-bit** boot files → **`bcdboot` repair**  
3. If firmware is **IA32-only** + **x64 CPU** → **hybrid bridge** (not a hard stop):
   - Download **CSMWrap** `csmwrapia32.efi` (GitHub release)
   - Stage on ESP (`EFI\MagicUpgrade\` + selectable `bootia32.magic.efi`)
   - Install BIOS boot files (`bcdboot /f BIOS`)
   - Chain: `IA32 UEFI → CSMWrap → SeaBIOS → BIOS bootmgr → Windows x64`
   - **Secure Boot must be disabled**
   - Keep-apps max on 32-bit OS remains **Win10 22H2 x86**; Win11 x64 needs clean install after hybrid
   - `--cli --hybrid-activate` replaces default `bootia32.efi` (stock backed up)
4. Does not ship unsigned CSMWrap inside the EXE (downloaded on demand)

## System Reserved / EFI (SRP) fix

Classic setup failure when the EFI System Partition (UEFI) or System Reserved (BIOS/MBR) has too little free space for Windows 11 feature updates.

Safe strategy (no third-party Partition Magic GUI auto-run):

1. Mount the ESP or System Reserved on whatever free letter or folder the drive map chooses (`mountvol <letter> /S` only for the firmware system partition)  
2. Free space: `EFI\Microsoft\Boot\Fonts\*.ttf`, OEM firmware folders under `EFI\<OEM>\`, temp/logs  
3. If still under ~50 MB free or partition under ~260 MB — **smart planner** (`partition_smart.py`):
   - Grow ESP/SRP in-place into adjacent free space when possible  
   - Else smart shrink `C:` (or optional large data NTFS) and create ~512 MB boot partition  
   - Fix Windows boot (`bcdboot` / BCD heal); preserve Linux GRUB EFI + repair guide  
   - If free space is not adjacent (true move needed): stage GParted/qparted smart scripts + ISO (never auto-boot)  
   - Finish scorecard: layout / size / postflight / deep boot checks  
4. Legacy fallbacks: diskpart create, PS Storage, partition backup regenerate, FreeDOS  
5. Runs automatically before each upgrade step; also GUI **Fix ESP/SRP** / `--cli --srp`

## Hard non-bypassable limits

- No 32-bit Windows 11
- No SSE4.2 / POPCNT → no 24H2+ boot
- Firmware must boot UEFI after MBR→GPT

## References

- https://learn.microsoft.com/windows/deployment/upgrade/setupdiag
- https://learn.microsoft.com/troubleshoot/windows-client/setup-upgrade-and-drivers/windows-10-upgrade-resolution-procedures
- https://support.microsoft.com/windows (upgrade error codes)
- https://www.sysnative.com/forums/ (WIMMount / SafeOS)
- https://github.com/builtbybel/FlyOOBE
- https://github.com/pbatard/Fido
- https://learn.microsoft.com/windows/deployment/mbr-to-gpt
- VeraCrypt leftover `SetupConfig.ini` / ReflectDrivers (community reports)
