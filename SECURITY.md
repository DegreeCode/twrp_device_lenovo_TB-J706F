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

### A/B OTA profiles

Both profiles require the exact set of distinct partition names. Recovery checks the payload hashes and marks the inactive target unbootable before unlocking it. The sideload engine checks the approved slot and image plan before preparing dynamic partitions and again after verification.

| Profile | Required images | Writable block devices during installation |
| --- | --- | --- |
| Full | `boot`, `recovery`, `system`, `system_ext`, `product`, `vendor`, `dtbo`, `vbmeta`, `vbmeta_system` | Five inactive physical partitions and shared `super` |
| Stock-dependent | `boot`, `recovery`, `system`, `system_ext`, `product`, `vendor` | Inactive `boot` and `recovery`, and shared `super` |

For a stock-dependent OTA, recovery requires ZIP signature verification and an exact match to a preverified AVB image set. The current reference is S630601 ROW. The target sizes and SHA-256 digests in [OtaProfiles.h](bootctrl/OtaProfiles.h) belong to the signed `vbmeta` and `vbmeta_system` chain and `dtbo` pinned in [StockOta.h](bootctrl/StockOta.h). Recovery checks firmware image prefixes on both slots and compares the retained partitions' identities, full-device hashes and read-only state before and after installation. Recovery rejects any unverified combination before marking the target unbootable.

Adding another combination requires independently verifying the firmware, AVB keys and descriptors, chained rollback location, and all corresponding image hashes together. A package cannot supply its own trust anchors. Offline checks do not establish the device's stored rollback counters.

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
