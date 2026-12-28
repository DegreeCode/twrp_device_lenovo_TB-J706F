# TB-J706F TWRP 12.1 validation checklist (`v1.1.4`)

## 1. A/B `payload.bin` OTA & Slot B live validation

- [ ] Test the six-image path on hardware with a verified matching AVB chain. Confirm that the three retained partitions stay locked and byte-identical through installation, interruption and retry.
- [ ] On test hardware with a verified recovery path, check interrupted installs, manual switch rejection, a full OTA retry and Android success marking. Confirm bootloader fallback and AVB rollback limits before using a production device.
- [ ] Populate a bootable slot B with `system_b`, `system_ext_b`, `product_b`, `vendor_b`, `boot_b`, `recovery_b`, `dtbo_b`, `vbmeta_b`, and `vbmeta_system_b`. Switch between A and B and verify that both boot.
- [ ] Apply a full ZUI 14 or Android 12+ `payload.bin` OTA to a populated inactive slot on hardware. Verify logical partition writes to `super`, boot the updated slot, and check integrity.

## 2. MTP, USB, removable media & stylus hardware validation

### Read-only RAM boot checks

- [ ] Investigate intermittent USB reconnect delays. In v1.1.4 RAM testing, two of six `adb reconnect` commands took about 12.6 seconds and both interfaces were available within 15.2 seconds. Compare host transport, USB enumeration and recovery timings.
- [ ] Unplug and reconnect the cable with an MTP session open. Verify a fresh session, no duplicate storage entries and recovery of both USB functions. Toggle MTP off and on, then check that writable removable media still report `0x0000`.

### External hardware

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
