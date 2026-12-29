# TB-J706F TWRP 12.1 validation checklist (`v1.1.8`)

## v1.1.8 · Prevent the 4 KiB startup write to `/misc`

- [ ] Verify on hardware that explicit recovery, fastboot and rescue requests still work.
- [ ] On A and B, verify that a normal reboot returns to the system without an extra recovery menu.

## Partition maps and A/B OTA

- [ ] Test the six-image OTA profile with a matching AVB chain. Verify that `dtbo`, `vbmeta` and `vbmeta_system` stay locked and byte-identical through installation, interruption and retry.
- [ ] On test hardware with a verified recovery path, interrupt a full OTA, confirm manual activation of the incomplete target is rejected, and retry the installation.
- [ ] Verify automatic bootloader fallback and AVB rollback limits on test hardware.

## F2FS and FBE

- [ ] Test relock with MTP disabled and cancellation of credential entry. Verify key eviction, unmounts and zero userdata writes in both cases.
- [ ] On disposable data, verify there is no repair or second mount attempt after an unclean F2FS refusal. Confirm automatic unlock resumes after a clean Android shutdown.
- [ ] Verify read-only FBE unlock on ZUI 14. On Android 12+ custom ROMs, check vendor profile validation and decryption in TWRP.
- [ ] Add decryption backends for KeyMint AIDL and `metadata_encryption`.

## MTP and USB

- [ ] Repeat the reconnect tests on other hosts and USB controllers. Check that a timeout or unbind still allows a fresh connection.
- [ ] Unplug and reconnect the cable with an MTP session open. Verify a fresh session, no duplicate storage entries and recovery of both USB functions. Toggle MTP off and on, then check that writable removable media still report `0x0000`.

## Removable media and stylus

- [ ] Test microSD at boot and on hotplug. Check mounting, MTP refresh, removal, and reinsertion without restarting recovery.
- [ ] Connect a USB-C OTG drive, using a powered hub if needed. Verify host negotiation, detection, safe removal, and return to ADB/MTP device mode.
- [ ] Check FAT32, exFAT, and NTFS mount options, MTP transfer hashes, and hardware write protection on disposable cards and drives.
- [ ] Run full GUI backups to physical microSD and USB-C OTG storage and verify the SHA-256 digests.
- [ ] Check Lenovo stylus input, pressure, and edge alignment with a compatible pen.

## Flashed recovery and destructive tests

- [ ] With TWRP flashed to recovery, verify reboot into `fastbootd` and test flashing and resizing logical partitions in `super`.
- [ ] On disposable user data, test Format Data, Android 11 re-encryption on first boot, and a full backup/restore cycle. Confirm Wi-Fi, sensors, audio, and Widevine L1 still work.
