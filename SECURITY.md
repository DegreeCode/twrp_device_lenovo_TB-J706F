# Security Policy

## Supported Versions

| Version / Branch | Supported |
| --- | --- |
| `v1.1.x` / `next` | :white_check_mark: Yes |
| `v1.0` / `v1.0.x` | :x: No |
| `beta*` / `alpha*` pre-releases | :x: No |

## Security Model & Safety Invariants

This unofficial TWRP 12.1 port for the **Lenovo Tab P11 Pro (`TB-J706F`)** enforces a **2-tier partition protection model** designed to prevent accidental corruption of factory calibration, baseband identity, and Widevine L1 DRM keys:

- At recovery boot, all **33 ROW partitions** are locked read-only via `BLKROSET=1` (with `BLKROGET==1` readback and distinct `st_rdev` verification).
- **19 permanent protected partitions** (`persist`, `ssd`, `keystore`, `frp`, `fpinfo`, `lenovocust`, `lenovoraw`, `cdt`, `ddr`, `devinfo`, `dip`, `spunvm`, `limits`, `uefivarstore`, `secdata`, `modemst1`, `modemst2`, `fsg`, `fsc`) must **never** be unlocked, written, flashed, or wiped—including during ZIP installs, `adb sideload`, wipe/format operations, or A/B slot operations.
- The public Boot Control HAL rejects manual activation of unbootable slots. Only the OTA installer can select a marked target after successful partition verification and relocking. The two GPTs and the UFS boot LUN are separate writes. Physical power loss during the switch may require manual recovery.
- FBE decryption runs strictly **read-only** (`ro,inlinecrypt,disable_roll_forward`) with automatic key eviction on lock/cancel and fail-closed verification of `/vendor` HAL binaries (`j706f-profile`).

## Reporting a Vulnerability

**Please do not report security or partition-safety vulnerabilities through public GitHub issues.**

Instead, please report them privately using GitHub Security Advisories:

- **Private Vulnerability Reporting**: https://github.com/DegreeCode/twrp_device_lenovo_TB-J706F/security/advisories/new

### What to Include

To help reproduce and fix the issue quickly, please include:

1. Affected release tag or commit SHA.
2. Installed firmware/ROM variant (e.g., S630601 ROW Android 11, ZUI 14, custom ROM).
3. Step-by-step reproduction instructions or proof of concept.
4. Impact assessment (e.g., `BLKROSET` bypass, unauthorized write/wipe path, GPT corruption, FBE key retention/leak).
5. Redacted logs (`/tmp/recovery.log`, `dmesg`, or diagnostic tool output) with no personal serial numbers, PINs, or DRM keys.

### Response Expectations

This is an unofficial, community-maintained project handled on a best-effort basis:

- **Initial acknowledgement**: Target within **7 days**.
- **Triage & fix**: Confirmed safety/security regressions affecting `v1.1.x` / `next` are prioritized, verified with host tests and non-destructive `fastboot boot` checks, and disclosed after a fix is available.

## Scope

### In Scope
- Bypass of 33-partition read-only (`BLKROSET=1`) or 19-partition permanent write/wipe protection.
- Unsafe `Flash_Image`, raw restore, `update-binary` ZIP, `adb sideload`, or `payload.bin` policy bypasses.
- UFS GPT (`sde`/`sda`) or `bBootLunEn` corruption or missing rollback in `j706f-bootctl` / `BootControl`.
- Unsafe `Factory_Reset` / `Format_Data` behavior in `j706f-wipe` or `partitionmanager.cpp`.
- FBE key leakage, missing key eviction, or `/vendor` HAL verification (`j706f-profile`) bypasses.

### Out of Scope
- Physical-access attacks inherent to an unlocked bootloader or standard recovery `adbd` root shell (`twrp_J706F-eng`).
- Vulnerabilities in stock Lenovo or Qualcomm proprietary firmware, bootloader (`abl`/`xbl`), or TrustZone (`qseecom`).
- General upstream AOSP or TWRP vulnerabilities not introduced by this device tree or its recovery and update_engine patches (please report those upstream).
