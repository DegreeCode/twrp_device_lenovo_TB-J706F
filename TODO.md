# TB-J706F TWRP 12.1 Follow-up & Remaining Gaps (`v1.1.0`)

## Completed Real-Device & Policy Verifications (`v1.0`)

- [x] **`v1.1.0` Controlled writable removable storage**: `/external_sd` and `/usb-otg` mount `rw,nosuid,nodev` on allowlisted ROW hosts while logical partitions remain `ro,noload` and `/data`/`/metadata` stay absent from `recovery.fstab` (host-tested).
- [x] **`v1.1.0` Android 12 / ZUI 14 FBE support**: `j706f-zui14.sha256` (30 vendor hashes) is packaged and verified; real ZUI 14 `14.0.280_230626` SDK 30 vendor freeze is detected as `zui14_a12` with strict SHA-256 pinning; Keymaster HIDL 4.1 (`j706f-keymaster-41`) is supported; Android 12+ Keystore 2.0 `persistent.sqlite` synthetic-password blobs are read via `?immutable=1` read-only fallback; WAL-mode `locksettings.db` reads use `?immutable=1` (host-tested).
- [x] **`v1.1.0` Controlled A/B `payload.bin` ROM/OTA ZIP installation**: strict `DeltaArchiveManifest` partition allowlisting (9 OS partitions only), controlled inactive-slot + `super` RAII scoped unlock/relock, lab mode blocked, and pre/post 33-partition `BLKROSET=1` enforcement (host-tested).
- [x] **`v1.0.1` / `v1.0.2` fixes**: live SM7150 TSENS CPU thermal resolution, smoother thermal updates, Korean language pack, and none-lock CE unlock fixes.

- [x] Physical USB disconnect/reconnect while TWRP is idle: ADB and MTP (`18d1:4ee2`) recover automatically without rebooting.
- [x] Physical power key screen blanking/wake (`brightness 0 <-> 200`) and 4-corner Goodix GT7386 touch alignment.
- [x] Hardware Keymaster 4.0 / Gatekeeper 1.0 / QSEECom (`unshare -m`) startup and read-only FBE decryption on S630601 ROW Android 11 (DE + PIN `1234` CE + `/sdcard` RO bind + MTP exposure + key eviction + clean Android 11 reboot).
- [x] Controlled active-slot `Flash_Image` (`dtbo_a`, `boot_a`), no-external-storage Raw Restore (`/tmp/...`, tampered/missing sidecar rejection + stock round-trip SHA-256 match), controlled local `update-binary` ZIP and `adb sideload`, A/B `payload.bin` envelope validation and installation block, and 33-partition `BLKROSET=1` preservation (`ssd`/`persist` writes return `EPERM`).
- [x] Live SM7150 UFS LUN (`sda`–`sdf`) GPT geometry (`alt_lba - 4`), Qualcomm Type GUID swap model, 40-byte `UFS_IOCTL_QUERY` (`bBootLunEn=1`), `j706f-bootctl --status` / `--set-active B` fail-closed refusal (`target slot not populated`), and `j706f-profile` multi-ROM ROW verification.
- [x] Safe Wipe/Format 2-tier guardrails (`j706f-wipe --check-policy`, `/tmp` media-preserving dry-run, locked `Factory_Reset` fail-closed refusal, permanent 19 + `misc` blocking).

## Remaining Feature Gaps & Limitations (vs. General-Purpose TWRP Builds)

### 1. A/B `payload.bin` ROM ZIP Installation & `super` Writes (Live-Hardware E2E Remaining)
- [x] Controlled A/B `payload.bin` OTA installation is implemented and host-verified (`CrAU` v2 envelope/hashes, strict `DeltaArchiveManifest` allowlist, inactive-slot + `super` `ScopedOtaSlotUnlock`, lab blocked, pre/post 33-partition `BLKROSET=1`). The 19 permanent factory partitions and 3 private partitions remain protected.
- [ ] Remaining live-hardware validation: execute a full real ZUI 14 / Android 12+ `payload.bin` OTA update and `super` logical write on a populated inactive slot, then boot and verify integrity.

### 2. Writable Backup Storage Targets (`/sdcard` RO & Removable Media `rw`)
- [x] Controlled writable mounting for `/external_sd` and `/usb-otg` (`rw,nosuid,nodev`) is implemented and host-verified; `/data` and `/sdcard` intentionally remain read-only (`ro,inlinecrypt,disable_roll_forward`).
- [ ] Remaining live-hardware validation: full GUI backup to physical microSD/USB-C OTG and SHA-256 verification on disposable media.

### 3. Physical Removable Media & Stylus Pen (Hardware Accessories Unavailable)
- [ ] Insert a physical microSD card before boot and hotplug after TWRP starts; confirm mount, MTP refresh, removal, and reinsertion without restart.
- [ ] Connect a physical USB-C OTG drive (with a powered hub if needed); verify host negotiation, detection, safe removal, and return to ADB/MTP device mode.
- [ ] Verify FAT32, exFAT, and NTFS on real cards and USB drives (mount options, MTP transfer SHA-256, and hardware write protection on disposable media; RAM-backed fixtures passed in QEMU).
- [ ] Check Lenovo stylus pen input, pressure, and edge alignment with a compatible pen.

### 4. Android 12 (ZUI 14) & Android 12+ Custom ROM FBE Support
- [x] ZUI 14 / Android 12 vendor profiles (including SDK 30 vendor freeze `14.0.280_230626`), Keymaster HIDL 4.1, strict `j706f-zui14.sha256` pinning, and Android 12+ Keystore 2.0 synthetic-password read-only fallback are implemented and host-verified.
- [ ] Remaining live-hardware validation: real-device ZUI 14 encrypted `/data` unlock and Android 12+ custom ROM boot/pin verification.
- [ ] Add KeyMint AIDL and `metadata_encryption` decryption backends; these profiles still fail closed safely rather than attempting unverified decryption.

### 5. Destructive & Flashed-Recovery Real-Device E2E Checks
- [ ] Flash TWRP to the recovery partition and verify `reboot-to-fastboot` (`fastbootd`) plus `super` logical partition flashing/resizing (temporary `fastboot boot` RAM boots cannot survive a bootloader reboot cycle).
- [ ] Populate a complete bootable slot B (`system_b`, `system_ext_b`, `product_b`, `vendor_b`, `boot_b`, `recovery_b`, `dtbo_b`, `vbmeta_b`, `vbmeta_system_b`) and verify live slot A <-> B switching and boot.
- [ ] Execute a destructive E2E Format Data + Android 11 re-encryption initial boot + full backup/restore cycle on disposable user data (confirming Wi-Fi, sensors, audio, and Widevine L1 remain intact; currently verified via host unit tests and `/tmp` dry-run).
