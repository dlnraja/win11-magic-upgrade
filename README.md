# Win11 Magic Upgrade

[![CI](https://github.com/dlnraja/win11-magic-upgrade/actions/workflows/ci.yml/badge.svg)](https://github.com/dlnraja/win11-magic-upgrade/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/dlnraja/win11-magic-upgrade)](https://github.com/dlnraja/win11-magic-upgrade/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Publisher:** [dlnraja](https://github.com/dlnraja) · signed EXE / version resources identify `dlnraja`

Portable **autonomous one-click** upgrader: **Windows 8 / 8.1** (including **Media Center Key Edition**), Windows 10 (including **1511** and other obsolete builds), and older Windows 11 → **Windows 11 latest**, keeping **files and apps**, with a recursive multi-hop chain across reboots.

Inspired by **Flyby11 / FlyOOBE**, but the runtime is **pure Python (PyInstaller)**:

- **No .NET Framework 4.x** on the target PC  
- **No PowerShell** engine  
- **No FlyOOBE** GUI  
- **Full Flyby11 bypass parity**: `setupprep /Product Server` + `/Compat IgnoreWarning` + `/MigrateDrivers All` + LabConfig unattend + MoSetup/HwReqChk

> **English** · [Français](docs/README.fr.md)

**Docs:** [Architecture](docs/ARCHITECTURE.md) · [Boot / latest Win11](docs/BOOT_FIRMWARE.md) · [Migration bugs & patches](docs/MIGRATION_BUGS.md) · [Latest release](https://github.com/dlnraja/win11-magic-upgrade/releases/latest)

## Quick start

1. Download **`Win11MagicUpgrade-Portable-v*.zip`** from [Releases](https://github.com/dlnraja/win11-magic-upgrade/releases/latest)  
   (**prefer ZIP** — Chrome often blocks the naked `.exe`)
2. Extract, then run as Administrator: `Win11MagicUpgrade.exe` or `Win11MagicUpgrade.cmd`
3. Click **ONE-CLICK — Full migration** (that’s it).

Release binaries are Authenticode-signed via **[SignPath Foundation](https://signpath.org/)** / [SignPath.io](https://signpath.io) when OSS signing is enabled — [CODE_SIGNING_POLICY.md](docs/CODE_SIGNING_POLICY.md) · [Privacy](docs/PRIVACY.md).

Chrome / SmartScreen warning? → **[Download help](docs/DOWNLOAD.md)** · **[Code signing A+B](docs/CODESIGN_A_AND_B.md)** · **[Policy](docs/CODE_SIGNING_POLICY.md)** · **[PFX / SignPath](docs/CODESIGN.md)**  
OEM (Acer/Asus/Toshiba/…)? → **[OEM boot / license / encryption](docs/OEM.md)**

```text
Win11MagicUpgrade.exe --cli --oneclick
```

## What One-Click does (full intelligent migration)

1. Auto-elevate + **auto-diagnose** + plan  
2. Install **all preventive patches** (persistent)  
3. **Flyby11/FlyOOBE** compat bypass (LabConfig / HwReqChk / unattend / setupprep)  
4. Runtime remediations / enrich / SupportGuide  
5. **Prefetch all needed Microsoft ISOs** for the chain  
6. Chain: ESP/SRP → (optional Win8→8.1) → Win10 22H2 → **Media Center offers / DVD Player** → MBR→GPT → hybrid → **mount ISO** → quiet Setup  
7. Auto-reboot + **RunOnce** until the **latest** build (as many Windows hops as needed)  

Secondary GUI buttons (Diagnose / Patch / …) are optional only — One-Click already includes them.

## Features

| Area | Behavior |
|------|----------|
| Auto-diag | Action plan (32-bit / MBR / obsolete / no SSE4.2 / unsupported HW) |
| Compat engine | LabConfig + MoSetup + HwReqChk spoof + CompatData soften + SetupConfig.ini |
| Preventives | Durable pack installed on the PC (`--install-patches`) |
| ISO | Official Microsoft CDN via urllib (Fido-compatible API). No API key |
| Latest Win11 | Release-health page picks the newest in-place feature update (26H2 over 26H1). Default target is 26H2 26300.10253 (KB5143899, 2026-12-11 OOB). December B 26300.10248 and security OOB 26300.10251 are superseded. November 2026 D previews stay recognized and are behind that floor. 23H2 is end of updates. Cumulative via `UsoClient` |
| MBR→GPT | `mbr2gpt` without wipe only when the PC can boot UEFI afterwards. Legacy-only BIOS keeps MBR. Required for post-26H2 Windows 11 on UEFI-capable CSM PCs (KB5143468 / KB5142933) |
| ESP / SRP | Cleanup + enlarge (~512 MB) — idempotent, resume-safe |
| Boot 32/64 | PE detect; bcdboot repair; **hybrid CSMWrap** for IA32-only UEFI; optional **OpenDuet** stick for legacy-only BIOS (OpenCorePkg 1.0.9, fallback 1.0.8). Future Windows 11 releases after 26H2 need that UEFI bridge when the firmware has no native UEFI |
| Stability | Resume-safe `$WINDOWS.~BT`, no reboot loops, timeouts, atomic state |
| Logs | Panther-style `setupact` / `setuperr` + Desktop `MigrationReport` + `SupportGuide` |
| Blocker apps | Soft-uninstall Acronis/EaseUS/Macrium/LGS/VPN… before Setup; **winget restore** compatible versions after (LGS→G HUB) |
| Confidence | Pre-flight score green/orange/red + dry-run chain preview |
| Compat scan | CompatData/Appraiser soften + blocker drivers/apps |
| Settle / post | WU + DVD offers 2nd pass; post-migration checklist; Support ZIP |
| Runtime | Pure Python EXE — **no .NET 4.x / no PowerShell** |

Idea maps: **[docs/IDEAS_200.md](docs/IDEAS_200.md)** (200 researched) · [IMPROVEMENTS.md](docs/IMPROVEMENTS.md) · [TEST_MATRIX.md](docs/TEST_MATRIX.md)

## CLI (admin)

```text
Win11MagicUpgrade.exe --cli --oneclick         # Fully autonomous
Win11MagicUpgrade.exe --cli --install-patches  # Persistent preventive pack only
Win11MagicUpgrade.exe --cli --patch            # Preventives + runtime + SupportGuide
Win11MagicUpgrade.exe --cli --patch-deep       # + DISM RestoreHealth / SFC
Win11MagicUpgrade.exe --cli --srp              # Fix ESP / System Reserved only
Win11MagicUpgrade.exe --cli --mbr              # MBR→GPT + bootmgr
Win11MagicUpgrade.exe --cli --hybrid           # Stage CSMWrap IA32 hybrid
Win11MagicUpgrade.exe --cli --diagnose
Win11MagicUpgrade.exe --cli --openduet-prepare
Win11MagicUpgrade.exe --cli --openduet-write --disk N          # dry-run, prints confirm token
```

## Situation → action

| Situation | What the app does |
|-----------|-------------------|
| Unsupported TPM / CPU / Secure Boot | Full bypass stack: LabConfig + MoSetup + HwReqChk + CompatData soften + **media Appraiser neutralize** + `/product server` + `/compat IgnoreWarning`. Bypass does not add a TPM. After November 2026 updates (KB5132061 / KB5132059 and later), a PC with no TPM or certain third-party vTPM can show high `svchost.exe` CPU, slow sign-in, and Event Viewer `KeyPreGenTask` errors `0x80090010` / `0x80090030`. Check with `Get-Tpm`; enable TPM 2.0 if the firmware supports it. Details: [docs/ERROR_REFERENCE.md](docs/ERROR_REFERENCE.md) |
| ESP / System Reserved full | Cleanup + enlarge (`--cli --srp`) |
| MBR disk on UEFI (or UEFI-capable CSM) | Auto `mbr2gpt` (no wipe) + bcdboot, unless Secure Boot would reject the new boot manager |
| Secure Boot on, 2023-signed boot manager, db missing Windows UEFI CA 2023 (or SVN/dbx would reject it) | Refuse the boot-file change and Setup, explain why, keep the current loader (`docs/BOOT_FIRMWARE.md`) |
| Legacy-only BIOS (no UEFI) | Keep MBR/BIOS boot on 24H2–26H2. Optional OpenDuet USB (`docs/BOOT_FIRMWARE.md`) — never writes a disk without a confirm token. Post-26H2 Setup stops on Legacy BIOS |
| Win10 1511 / obsolete | Intermediate **Win10 22H2** then the detected Win11 feature update (RunOnce) |
| Win8 / 8.1 (+ Media Center) | Inplace → Win10 22H2 (`ei.cfg`/`pid.txt` for MC) → DVD Player offer step → Win11 latest |
| 32-bit Windows | Max **Win10 22H2 x86** (keep apps) — Win11 needs clean x64 |
| No SSE4.2 / POPCNT | Max **Win10 22H2 x64** — cannot boot Win11 24H2+ |

Legacy Media Center / DVD Player details: **[docs/LEGACY_OS.md](docs/LEGACY_OS.md)** · [FR](docs/LEGACY_OS.fr.md)

## Legacy BIOS removal (December 2026)

Microsoft published [KB5143468 / KB5142933](https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/12/kb5143468-legacy-bios-boot-support-removal-from-future-windows-releases) on 2026-12-12. Starting in January 2027, Windows Insider Preview builds support only UEFI firmware. The next Windows 11 release after 26H2 removes Legacy BIOS (PC/AT / CSM) boot components. Current supported releases **24H2, 25H2, 26H1, and 26H2 remain unaffected** and continue to boot on Legacy BIOS.

On those future releases, Setup stops on Legacy BIOS with `The PC must use UEFI firmware (Legacy BIOS isn't supported).` Registry, Rufus, and FlyOOBE requirement bypasses cannot boot that media on Legacy BIOS, because the BIOS boot components are gone.

That is why this project already converts MBR to GPT with MBR2GPT on UEFI-capable PCs and then expects firmware to boot UEFI, and why the optional OpenDuet+OpenCore stick matters on pure Legacy-only BIOS: it presents a software UEFI layer so a future UEFI-only Windows 11 release can start. Details: [docs/BOOT_FIRMWARE.md](docs/BOOT_FIRMWARE.md) · [docs/ERROR_REFERENCE.md](docs/ERROR_REFERENCE.md).

## Logs

| File | Location |
|------|----------|
| `setupact.log` / `setuperr.log` | `%LOCALAPPDATA%\Win11MagicUpgrade\Panther\` |
| `MigrationReport.txt` | same folder **and Desktop** |
| `SupportGuide.txt` | state folder **and Desktop** |
| `compat-engine.json` | `%LOCALAPPDATA%\Win11MagicUpgrade\` |
| `installed-preventive-patches.json` | same |

## Build

```powershell
powershell -ExecutionPolicy Bypass -File .\build\build_exe.ps1
```

Output: `dist\Win11MagicUpgrade-Portable\`

## CI/CD

- **CI** (`.github/workflows/ci.yml`): Python compile, i18n parity  
- **Release** (`.github/workflows/release.yml`): portable package on `v*` tags  

## License

MIT — see [LICENSE](LICENSE). Vendored Fido remains under its upstream license (see [NOTICE](NOTICE)).

## Disclaimer

Unsupported-hardware installs are not guaranteed by Microsoft. Always back up first. **POPCNT/SSE4.2 cannot be spoofed** for Windows 11 24H2+.
