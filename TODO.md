# TB-J706F TWRP 12.1 validation checklist (`v1.1.2`)

## 1. A/B `payload.bin` OTA & Slot B live validation

- [x] RAM-boot v1.1.2 on S630601 ROW and confirm that the running slot, all 21 GPT pairs and the UFS boot LUN agree on successful slot A. Return to stock Android with unchanged bootloader slot flags and retry counts.
- [x] Confirm read-only status twice on all 33 distinct block devices, including the 19 permanently protected partitions. Check read-only mounts and UFS write counters during recovery.
- [x] Compare the bootable flag with actual slot occupancy. Slot B had zero retries and no allocated logical extents on the test device despite `bootable_b=1`.
- [ ] On test hardware with a verified recovery path, check interrupted installs, manual switch rejection, a full OTA retry and Android success marking. Confirm bootloader fallback and AVB rollback limits before using a production device.
- [ ] Populate a bootable slot B with `system_b`, `system_ext_b`, `product_b`, `vendor_b`, `boot_b`, `recovery_b`, `dtbo_b`, `vbmeta_b`, and `vbmeta_system_b`. Switch between A and B and verify that both boot.
- [ ] Apply a full ZUI 14 or Android 12+ `payload.bin` OTA to a populated inactive slot on hardware. Verify logical partition writes to `super`, boot the updated slot, and check integrity.

## 2. Removable media & stylus hardware validation

- [ ] Test microSD at boot and on hotplug. Check mounting, MTP refresh, removal, and reinsertion without restarting recovery.
- [ ] Connect a USB-C OTG drive, using a powered hub if needed. Verify host negotiation, detection, safe removal, and return to ADB/MTP device mode.
- [ ] Check FAT32, exFAT, and NTFS mount options, MTP transfer hashes, and hardware write protection on disposable cards and drives.
- [ ] Run full GUI backups to physical microSD and USB-C OTG storage and verify the SHA-256 digests.
- [ ] Check Lenovo stylus input, pressure, and edge alignment with a compatible pen.

## 3. ZUI 14 / Android 12+ custom ROM FBE live validation

- [ ] Unlock encrypted `/data` on a ZUI 14 device and verify read-only access. Check boot, vendor pin verification, and FBE unlock on Android 12+ custom ROMs.
- [ ] Add decryption backends for KeyMint AIDL and `metadata_encryption`.

## 4. Flashed-recovery & destructive E2E checks

- [ ] With TWRP flashed to recovery, verify reboot into `fastbootd` and test flashing and resizing logical partitions in `super`.
- [ ] On disposable user data, test Format Data, Android 11 re-encryption on first boot, and a full backup/restore cycle. Confirm Wi-Fi, sensors, audio, and Widevine L1 still work.
