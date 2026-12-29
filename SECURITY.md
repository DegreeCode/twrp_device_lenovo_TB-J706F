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
- Starting with `v1.1.8`, recovery locks `/misc` before parsing startup arguments. The bootloader control block (BCB) remains readable for explicit recovery, fastboot and rescue requests. Recovery skips both startup writeback and clearing, so an ordinary RAM boot requires **zero BCB writes**. Host tests cover the code paths. Live write-counter checks on both slots remain pending.
- **19 permanent protected partitions** (`persist`, `ssd`, `keystore`, `frp`, `fpinfo`, `lenovocust`, `lenovoraw`, `cdt`, `ddr`, `devinfo`, `dip`, `spunvm`, `limits`, `uefivarstore`, `secdata`, `modemst1`, `modemst2`, `fsg`, `fsc`) must **never** be unlocked, written, flashed, or wiped—including during ZIP installs, `adb sideload`, wipe/format operations, or A/B slot operations.
- The public Boot Control HAL rejects manual activation of unbootable slots. Only the OTA installer can select a marked target after successful partition verification and relocking. The two GPTs and the UFS boot LUN are separate writes. Physical power loss during the switch may require manual recovery.
- FBE sessions require read-only userdata and verified `/vendor` HAL binaries. On the stock ROW kernel, F2FS requires a clean checkpoint and uses `ro,nodiscard,background_gc=off`, retaining `inlinecrypt` when specified by the vendor profile. Recovery checks both the block lock and the mounted filesystem before installing keys. Ext4 retains `ro,noload`. Lock and cancel evict the keys.
- If F2FS needs recovery, TWRP leaves `/data` locked. Boot Android and shut it down normally before retrying. On this kernel, `disable_roll_forward` and `norecovery` can trigger quota node writes during a read-only mount.
- Relock stops the MTP child before removing the internal media bind. Recovery checks the userdata device number and `/media/0` bind root before remounting or unmounting `/sdcard` and rejects stacked mounts. A busy key keeps the read-only data mount and RAM references available for retry. Only confirmed key absence permits normal data unmount. Recovery waits for the managed security services before releasing the read-only vendor mount. Vendor diagnostics report errno, numeric process IDs, namespace matches and reference counts without logging filenames or key IDs.

### A/B OTA profiles

Both profiles require the exact set of distinct partition names. Recovery checks the payload hashes and prepares the transaction without writing either GPT. It rejects disagreement between the active slots on `sde` and `sda`. After the scoped unlock succeeds, recovery marks the inactive target unbootable before starting the updater. The sideload engine checks the approved slot and image plan before preparing dynamic partitions and again after verification.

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
