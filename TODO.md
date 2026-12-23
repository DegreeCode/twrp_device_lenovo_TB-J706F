# TB-J706F Recovery Follow-up (`v1.0`)

## Completed Real-Device Hardware & Policy Verifications

- [x] Physical USB disconnect/reconnect while TWRP is idle: ADB and MTP (`18d1:4ee2`) recover automatically without rebooting.
- [x] Physical power key screen blanking/wake (`brightness 0 <-> 200`) and 4-corner Goodix GT7386 touch alignment.
- [x] Hardware Keymaster 4.0 / Gatekeeper 1.0 / QSEECom (`unshare -m`) startup and read-only FBE decryption (DE + PIN `1234` CE + `/sdcard` RO bind + MTP + key eviction + clean Android 11 reboot).
- [x] Controlled active-slot `Flash_Image` (`dtbo_a`, `boot_a`), no-external-storage Raw Restore (`/tmp/...`, tampered/missing sidecar rejection + stock round-trip SHA-256 match), controlled local `update-binary` ZIP and `adb sideload`, A/B `payload.bin` rejection, and `ALL_33_RO=1` preservation (`ssd`/`persist` writes return `EPERM`).
- [x] Live SM7150 UFS LUN (`sda`–`sdf`) GPT geometry (`alt_lba - 4`), Type GUID swap model, 40-byte `UFS_IOCTL_QUERY` (`bBootLunEn=1`), `j706f-bootctl --status` / `--set-active B` fail-closed refusal (`target slot not populated`), and `j706f-profile` multi-ROM ROW verification.
- [x] Safe Wipe/Format 2-tier policy (`j706f-wipe --check-policy`, `/tmp` media-preserving dry-run, locked `Factory_Reset` fail-closed refusal).

## Remaining Follow-ups (Hardware Accessories or Destructive E2E)

### Physical Removable Media & Pen (Accessories Not Currently Available)

- [ ] Insert a physical microSD card before boot and hotplug after TWRP starts; confirm mount, MTP refresh, removal, and reinsertion without restart.
- [ ] Connect a physical USB-C OTG drive (with powered hub if required); verify host negotiation, detection, safe removal, and return to ADB/MTP device mode.
- [ ] Verify FAT32, exFAT, and NTFS on real cards/USB drives (mount options, MTP transfer SHA-256, and writable backup policy once opened for removable media).
- [ ] Verify hardware write protection on disposable physical removable media.
- [ ] Check stylus pen input, pressure, and edge alignment with a compatible Lenovo pen.

### Destructive / Flashed-Recovery E2E Checks

- [ ] Test `reboot-to-fastboot` (`fastbootd`) and `super` logical partition flashing/resizing after flashing TWRP to the recovery partition (temporary `fastboot boot` RAM boots cannot survive a bootloader reboot cycle).
- [ ] Populate a complete bootable slot B (`system_b`, `system_ext_b`, `product_b`, `vendor_b`, `boot_b`, `recovery_b`, `dtbo_b`, `vbmeta_b`, `vbmeta_system_b`) and verify live slot A <-> B switching and boot.
- [ ] Perform a full destructive E2E Format Data + Android 11 re-encryption initial boot + backup/restore cycle on disposable user data (confirming Wi-Fi, sensors, audio, and Widevine L1 remain intact).
