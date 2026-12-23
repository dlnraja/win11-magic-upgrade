# Error reference

Machine-readable entries live in `data/error_catalog.json`. The engine loads that file from `python/engine/error_catalog.py`. A log line or Setup exit code matches the longest pattern. The matching entry supplies the cause and the repair order. Typographic apostrophes (`’`) are folded to ASCII `'` before matching, so both quote styles hit the same entry.

Sources are Microsoft Learn and Microsoft Support pages. The notes below are short pointers to those pages, not a copy of them.

## Diskpart

`assign` and `remove` act on the volume that has focus. `active` marks the MBR partition that has focus. `rescan` locates disks. A letter is `assign letter=S`, with no colon. The English and French argument errors are matched so a bad script stops and the next access method runs.

Source: [diskpart](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/diskpart). The UEFI `device` example is on [BCD system store settings for UEFI](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/bcd-system-store-settings-for-uefi?view=windows-11).

## bcdboot, bcdedit, bootsect, bootrec

`bcdboot C:\Windows /s S: /f UEFI` copies the UEFI boot files. `/f BIOS` copies the BIOS boot files. `/f ALL` copies both, and `/f` requires `/s`. `/l` sets the locale. `/c` is the documented switch that does not preserve existing BCD elements.

`bcdedit /export` then `/import` restores a system store. `/createstore` creates an empty store that is not the system store. `device` and `osdevice` use `partition=<letter>:`.

`bootsect /nt60 S: /mbr` writes Bootmgr-compatible boot code. `bootrec /fixmbr` rewrites only the master boot code and does not repair a damaged partition table. `bootrec /rebuildbcd` follows an export of the existing store.

Sources: [BCDBoot](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/bcdboot-command-line-options-techref-di?view=windows-11), [bcdedit](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/bcdedit), [bootsect](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/bootsect-command-line-options?view=windows-11), [Windows startup issues](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/windows-boot-issues-troubleshooting).

## Setup codes

`0xC1900101` is a generic rollback and usually means a driver. The extend code says which phase failed. `0xC1900101-0x20017` is documented as a driver, hardware, or third-party software failure during the upgrade boot phase. `0xC1900200` means the computer does not meet the minimum requirements. `0xC1900107` means a previous setup cleanup still needs a restart. `0x80070070` means there is not enough free disk space. `0x80070002` with extend `0x20009` can mean a second system disk was left connected.

Sources: [resolution procedures](https://learn.microsoft.com/en-us/troubleshoot/windows-client/setup-upgrade-and-drivers/windows-10-upgrade-resolution-procedures), [0xC1900101-0x20017](https://learn.microsoft.com/en-us/troubleshoot/windows-client/setup-upgrade-and-drivers/upgrade-fails-with-error-0xc1900101-0x20017), [result and extend codes](https://learn.microsoft.com/en-us/troubleshoot/windows-client/setup-upgrade-and-drivers/windows-10-upgrade-error-codes), [log files](https://learn.microsoft.com/en-us/windows/deployment/upgrade/log-files).

### Legacy BIOS removal (KB5143468 / KB5142933)

On January 2027 Insider Preview builds and on the next Windows 11 release after 26H2, Setup stops on Legacy BIOS with `The PC must use UEFI firmware (Legacy BIOS isn't supported).` Microsoft also publishes that sentence with a typographic apostrophe: `The PC must use UEFI firmware (Legacy BIOS isn’t supported).` Catalog id `setup-legacy-bios-uefi-required` matches both forms.

Cause: Microsoft removed Legacy BIOS (PC/AT / CSM) boot components from those future releases. Registry, Rufus, and FlyOOBE requirement bypasses do not restore the missing boot components. Current supported Windows 11 releases 24H2, 25H2, 26H1, and 26H2 remain unaffected and continue to boot on Legacy BIOS.

Remediation order:

1. If the firmware is UEFI-capable, convert MBR to GPT with MBR2GPT and switch firmware from CSM/Legacy to UEFI.
2. If the PC is pure Legacy-only BIOS with no UEFI, use the optional OpenDuet+OpenCore UEFI bridge. Do not run MBR2GPT on firmware that cannot boot UEFI.
3. Otherwise target a supported 26H2, 25H2, or 24H2 build.

Sources: [KB5143468 / KB5142933](https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/12/kb5143468-legacy-bios-boot-support-removal-from-future-windows-releases), [deprecated features](https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features).

### High CPU and KeyPreGenTask after November 2026 updates

Catalog id `post-update-keypregentask-tpm` matches `KeyPreGenTask`, `0x80090010`, and `0x80090030`.

Microsoft added this known issue on 2026-12-15. After the November 2026 Windows security update KB5132061 (Windows 11 24H2, 25H2, and 26H2) or KB5132059 (Windows 11 26H1) and later updates, some devices might show elevated CPU usage, delays with startup or sign-in, and applications or input that might stop responding. Microsoft has reported the issue in VDI environments. Task Manager might show high CPU usage by `svchost.exe`. Event Viewer might report repeated KeyPreGenTask failures with error codes `0x80090010` or `0x80090030`.

Microsoft reports the issue on devices without a TPM or with certain third-party virtual TPM (vTPM) configurations, and notes that Windows 11 requires TPM 2.0. This project can still upgrade PCs that lack TPM 2.0 by using Setup requirement bypasses. Those bypasses do not install a TPM, so a bypassed PC can still hit this known issue after updating.

Remediation order, from the Microsoft KB text:

1. Run `Get-Tpm` in an elevated PowerShell window.
2. If `TpmPresent` is False and the firmware supports TPM 2.0, enable TPM 2.0.
3. If TPM 2.0 cannot be enabled immediately, 24H2/25H2/26H2 Microsoft Support pages say IT administrators can apply a temporary mitigation by contacting Microsoft Support for business. The 26H1 pages document Known Issue Rollback Group Policy instead, and those 26H1 pages also list a KIR download named for Windows 11 24H2, 25H2, and 26H2.

Sources: [KB5132057](https://support.microsoft.com/en-us/servicing/os/windows-11/2026/11/kb5132057-windows-11-25h2-26h2-update), [KB5132265](https://support.microsoft.com/en-us/servicing/os/windows-11/2026/11/kb5132265-windows-11-26h1-update), [KB5132061](https://support.microsoft.com/en-us/servicing/os/windows-11/2026/11/kb5132061-windows-11-24h2-25h2-26h2-security-update), [KB5132059](https://support.microsoft.com/en-us/servicing/os/windows-11/2026/11/kb5132059-windows-11-26h1-security-update), [Enable TPM 2.0](https://support.microsoft.com/en-us/windows/enable-tpm-2-0-on-your-pc-1fd5a332-360d-4f46-a1e7-ae6b0c90645c), [Get-Tpm](https://learn.microsoft.com/en-us/powershell/module/trustedplatformmodule/get-tpm), [Windows 11 requirements](https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements), [Known Issue Rollback](https://learn.microsoft.com/en-us/troubleshoot/windows-client/group-policy/use-group-policy-to-deploy-known-issue-rollback).

## Boot stop codes

Status `0xc000000e` means the selected boot device is inaccessible. The documented correction is to set `{default}` device and osdevice, and `{bootmgr}` device, to a real partition. Stop `INACCESSIBLE_BOOT_DEVICE` (`0x7B`) is covered by the startup troubleshooting article, including a pending-update path that uses `DISM /Image:<windows> /Cleanup-Image /RevertPendingActions` only after `/get-packages`.

Source: [0xc000000e](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/windows-fail-to-start-status-0xc000000e), [startup issues](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/windows-boot-issues-troubleshooting).

`0xc0000225`, `0xc000000f`, and `0xc0000098` are matched as boot-file or BCD failures and use the same `bcdboot` and `/import` order. The command syntax comes from the BCDBoot page above. This catalog does not claim a separate Microsoft article for each of those three statuses.

### December 2026 hotpatch startup `0xC0000428` (KB5144098)

Catalog id `stop-0xc0000428` matches status `0xC0000428`.

Microsoft KB5144098 (2026-12-14) states that on a limited number of devices, Windows might fail to start and display error `0xC0000428`. The issue occurs when a device restarts after installing hotpatch updates released on or after December 8, 2026, such as KB5135659, KB5143587, or KB5143900, and Windows cannot verify the signatures of certain hotpatched drivers that load during startup. Microsoft observed the issue only on a limited number of enterprise devices within Microsoft's own environment, with no reports of the issue outside that environment.

The Microsoft fix is out-of-band hotpatch KB5144098 for OS Builds 26300.10191, 26200.10191, and 26100.10191. Microsoft states that this hotpatch installs and takes effect without requiring a restart. Repair is installing that OOB hotpatch. Consumer GA release pins stay at 26300/26200/26100.10253, 28000.3784, and 22631.7714.

Source: [KB5144098](https://support.microsoft.com/en-us/servicing/os/hotpatch/windows-11/2026/kb5144098-windows-11-24h2-25h2-26h2-security-update).

## Secure Boot

Windows 11 boot requires the Windows UEFI CA 2023 in `db`. `dbx` is checked before `db`. Event 1801 and `UEFICA2023` mark a device that still needs the 2023 certificates. Event 1808 is the completion signal described in Microsoft Q&A and the certificate-update article. SBAT and `dbx` failures, including event 1796, do not justify clearing `dbx`.

The published revocation lists were checked on 2026-11-18. The current x64 file is [dbx_x64.efiauth2](https://github.com/microsoft/secureboot_objects/blob/main/PostSignedObjects/SignedByKEK2023/dbx_x64.efiauth2) (KEK 2023). [Rufus 4.16](https://github.com/pbatard/rufus/releases/tag/v4.16) downloads that object from the GitHub contents API (`res/dbx/dbx_update.sh` on tag `v4.16`). The raw GitHub URL is the same file. The older [DBXUpdate.bin](https://github.com/microsoft/secureboot_objects/blob/main/PostSignedObjects/DBX/amd64/DBXUpdate.bin) path still exists, is a different file, and is only a fallback after both KEK 2023 URLs fail. Rufus 4.15 used that older path. This project does not write either file into firmware `dbx`. A failed download, including offline, leaves the local firmware variable as the only `dbx` input.

`0xc0430001` means Secure Boot rejected installation media whose `boot.stl` is missing or does not match the image. KB5132061 tells image maintainers to keep that file when they apply a dynamic update. In-place Setup is not blocked on a missing `boot.stl` alone when a boot loader already passed the signer check; the warning is still logged.

Sources: [key guidance](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-secure-boot-key-creation-and-management-guidance?view=windows-11), [certificate update](https://learn.microsoft.com/en-us/troubleshoot/windows-client/windows-security/update-secure-boot-certificates), [2023 CA transition](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/linux-distribution-guidance-handling-2023keys?view=windows-11), [KB5132061](https://support.microsoft.com/en-us/servicing/os/windows-11/2026/11/kb5132061-windows-11-24h2-25h2-26h2-security-update), [secureboot_objects](https://github.com/microsoft/secureboot_objects).

## Free and open tools

No source from these projects is copied into this repository. The list records what each one does, the license, and which repair name in `data/error_catalog.json` the idea maps to.

| Tool | License | What we took from it |
| --- | --- | --- |
| Startup Repair, bootrec, bcdboot, bcdedit, bootsect, DISM, SFC, reagentc | Microsoft Windows | The command order in the catalog. SFC offline uses `/offbootdir` and `/offwindir` only after the Windows letter is known. |
| SetupDiag | Microsoft, included with Setup | Read the logs before changing the disk. [SetupDiag](https://learn.microsoft.com/en-us/windows/deployment/upgrade/setupdiag) |
| Media Creation Tool | Microsoft, free download, not open source | Official media only. Not redistributed. |
| Boot-Repair | GPL-3.0-only | Back up first and write a diagnosis. [Launchpad](https://launchpad.net/boot-repair) |
| rEFInd | GPL-3.0-only for the rEFInd changes | Scan the ESP for loaders before replacing `bootmgfw.efi`. [Features](https://www.rodsbooks.com/refind/features.html) |
| OpenCore | BSD-3-Clause | Optional chain already in this project. [OpenCorePkg](https://github.com/acidanthera/OpenCorePkg) |
| GRUB | GPL-3.0-or-later | Leave the Linux EFI directory in place. [GRUB](https://www.gnu.org/software/grub/) |
| SystemRescue | GPL-3.0-only | Optional live disk. The rescue plan does not download it. [system-rescue.org](https://www.system-rescue.org/) |
| TestDisk | GPL-2.0-only | Manual partition-table recovery. Not launched automatically. [COPYING](https://github.com/cgsecurity/testdisk/blob/master/COPYING) |
| ms-sys | GPL-2.0-only | Not shipped. Windows `bootsect` is used instead, because ms-sys embeds boot records whose copyright is disputed. [ms-sys](https://ms-sys.sourceforge.net/) and [ms-sys-free](https://sourceforge.net/projects/ms-sys-free/) |
| EasyBCD | NeoSmart freeware, not open source | A menu entry and a one-time boot sequence. No EasyBCD files are included. |
| Rufus | GPL-3.0-only | A USB is bootable only after the boot files verify. Checked against [Rufus 4.16](https://github.com/pbatard/rufus/releases/tag/v4.16). |

## reagentc

`reagentc /info` shows whether Windows RE is enabled. `reagentc /enable` registers the default `Winre.wim` when no other image is set.

Source: [REAgentC](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/reagentc-command-line-options?view=windows-11).
