# TB-J706F TWRP 12.1 Follow-up & Remaining Gaps (`v1.0`)

## Completed Real-Device & Policy Verifications (`v1.0`)

- [x] Physical USB disconnect/reconnect while TWRP is idle: ADB and MTP (`18d1:4ee2`) recover automatically without rebooting.
- [x] Physical power key screen blanking/wake (`brightness 0 <-> 200`) and 4-corner Goodix GT7386 touch alignment.
- [x] Hardware Keymaster 4.0 / Gatekeeper 1.0 / QSEECom (`unshare -m`) startup and read-only FBE decryption on S630601 ROW Android 11 (DE + PIN `1234` CE + `/sdcard` RO bind + MTP exposure + key eviction + clean Android 11 reboot).
- [x] Controlled active-slot `Flash_Image` (`dtbo_a`, `boot_a`), no-external-storage Raw Restore (`/tmp/...`, tampered/missing sidecar rejection + stock round-trip SHA-256 match), controlled local `update-binary` ZIP and `adb sideload`, A/B `payload.bin` envelope validation and installation block, and 33-partition `BLKROSET=1` preservation (`ssd`/`persist` writes return `EPERM`).
- [x] Live SM7150 UFS LUN (`sda`–`sdf`) GPT geometry (`alt_lba - 4`), Qualcomm Type GUID swap model, 40-byte `UFS_IOCTL_QUERY` (`bBootLunEn=1`), `j706f-bootctl --status` / `--set-active B` fail-closed refusal (`target slot not populated`), and `j706f-profile` multi-ROM ROW verification.
- [x] Safe Wipe/Format 2-tier guardrails (`j706f-wipe --check-policy`, `/tmp` media-preserving dry-run, locked `Factory_Reset` fail-closed refusal, permanent 19 + `misc` blocking).

## Remaining Feature Gaps & Limitations (vs. General-Purpose TWRP Builds)

### 1. A/B `payload.bin` ROM ZIP Installation & `super` Writes
- [ ] Enable controlled A/B `payload.bin` OTA installation (`update_engine` / `super` logical partition writes) while preserving the 19 permanent protected partitions (`BLKROSET=1`) and verifying target slot integrity. Currently, standard `update-binary` ZIPs (e.g., Magisk, kernel ZIPs) and `adb sideload` work, while A/B `payload.bin` packages are verified (`CrAU` v2 + device check) and blocked from installation.

### 2. Writable Backup Storage Targets (`/sdcard` RO & Removable Media `ro`)
- [ ] Open controlled writable mounting for removable storage (microSD / USB-C OTG) so full backups can be saved directly from the TWRP GUI instead of staging through `/tmp` + `adb pull`. `/data` and `/sdcard` intentionally remain mounted read-only (`ro,inlinecrypt,disable_roll_forward`) for filesystem safety.

### 3. Physical Removable Media & Stylus Pen (Hardware Accessories Unavailable)
- [ ] Insert a physical microSD card before boot and hotplug after TWRP starts; confirm mount, MTP refresh, removal, and reinsertion without restart.
- [ ] Connect a physical USB-C OTG drive (with a powered hub if needed); verify host negotiation, detection, safe removal, and return to ADB/MTP device mode.
- [ ] Verify FAT32, exFAT, and NTFS on real cards and USB drives (mount options, MTP transfer SHA-256, and hardware write protection on disposable media; RAM-backed fixtures passed in QEMU).
- [ ] Check Lenovo stylus pen input, pressure, and edge alignment with a compatible pen.

### 4. Android 12 (ZUI 14) & Android 12+ Custom ROM FBE Support
- [ ] Add KeyMint AIDL and `metadata_encryption` decryption backends for ZUI 14 (Android 12) and newer Android 12+ custom ROMs. Currently, `j706f-profile` detects these profiles and fails closed safely rather than attempting unverified decryption (custom ROMs retaining Keymaster 4.0 HIDL without `metadata_encryption` are already supported by the dynamic profile path).

### 5. Destructive & Flashed-Recovery Real-Device E2E Checks
- [ ] Flash TWRP to the recovery partition and verify `reboot-to-fastboot` (`fastbootd`) plus `super` logical partition flashing/resizing (temporary `fastboot boot` RAM boots cannot survive a bootloader reboot cycle).
- [ ] Populate a complete bootable slot B (`system_b`, `system_ext_b`, `product_b`, `vendor_b`, `boot_b`, `recovery_b`, `dtbo_b`, `vbmeta_b`, `vbmeta_system_b`) and verify live slot A <-> B switching and boot.
- [ ] Execute a destructive E2E Format Data + Android 11 re-encryption initial boot + full backup/restore cycle on disposable user data (confirming Wi-Fi, sensors, audio, and Widevine L1 remain intact; currently verified via host unit tests and `/tmp` dry-run).
