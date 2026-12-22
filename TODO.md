# TB-J706F recovery follow-up

## Physical media

The Alpha 5 media build mounted FAT32, exFAT, and NTFS images in RAM. All three MTP downloads matched their source files before and after a software USB reconnect. The following checks still need hardware.

- [ ] Insert a microSD card before boot and again after TWRP starts. Verify that the SDHCI event selects the card, that removing it clears the mount and MTP entry, and that reinserting it works without a restart.
- [ ] Connect a USB-C drive through OTG. Check host negotiation, detection, safe removal, and return to USB device mode with ADB and MTP. Use a powered hub if the drive needs more power than the tablet supplies.
- [ ] Check FAT32, exFAT, and NTFS on real cards and USB drives with known test files. Record the detected filesystem, read-only mount options, and file hashes. RAM-backed fixtures cannot verify the physical connectors, card reader, or hotplug events.
- [ ] Download a known file from physical removable storage over MTP and compare its SHA-256 after reconnecting. Test uploads only with disposable writable media and a build that explicitly allows writes.

## Write protection

- [ ] Verify write protection with disposable media. The test filesystems stayed mounted read-only and their hashes matched. TWRP cleared the block-level read-only flags on the loop devices during startup. Check this behavior before relying on block-level protection.

## Hands-on checks

- [ ] Disconnect and reconnect the physical USB cable while TWRP is idle. Confirm that both ADB and MTP return without rebooting.
- [ ] Confirm visible screen blanking and wake with the physical power key, then check touch alignment at all four corners. The backlight recovered from zero after a simulated power key event.
- [ ] Check stylus input, pressure, and edge alignment with a compatible pen. The driver registers a pen device, but no pen was available for testing.

## Tests that need a separate recovery plan

- [ ] Test the recovery menu's reboot-to-fastboot path with a known recovery installation. A temporary RAM boot alone cannot guarantee which image the bootloader will load after a reboot.
- [ ] Verify a real boot from slot B only after a complete bootable B system is available. The current B logical partitions have no extents. The recovery Boot Control HAL is read-only.
