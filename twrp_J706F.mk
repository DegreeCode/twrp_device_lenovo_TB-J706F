$(call inherit-product, $(SRC_TARGET_DIR)/product/core_64_bit.mk)
$(call inherit-product, $(SRC_TARGET_DIR)/product/aosp_base.mk)
$(call inherit-product, vendor/twrp/config/common.mk)

PRODUCT_NAME := twrp_J706F
PRODUCT_DEVICE := J706F
PRODUCT_BRAND := Lenovo
PRODUCT_MANUFACTURER := Lenovo
PRODUCT_MODEL := Lenovo TB-J706F
PRODUCT_RELEASE_NAME := J706F
# Use the A/B recovery code path and keep the dedicated recovery partition.
AB_OTA_UPDATER := true
AB_OTA_PARTITIONS := boot recovery dtbo vbmeta vbmeta_system system system_ext vendor product
PRODUCT_USE_DYNAMIC_PARTITIONS := true
PRODUCT_BUILD_SUPER_PARTITION := false
PRODUCT_BUILD_VENDOR_IMAGE := false

# Keep TWRP image and removable-media flags out of the fs_mgr parser.
PRODUCT_COPY_FILES += device/lenovo/J706F/recovery/twrp.fstab:recovery/root/system/etc/twrp.fstab

PRODUCT_COPY_FILES += \
    device/lenovo/J706F/recovery/root/init.recovery.qcom.rc:recovery/root/init.recovery.qcom.rc \
    device/lenovo/J706F/recovery/root/twres/languages/ko.xml:recovery/root/twres/languages/ko.xml

# Supply the GT7386 configuration for direct kernel and ueventd requests.
# Do not package the controller firmware updater payload.
PRODUCT_COPY_FILES += \
    device/lenovo/J706F/prebuilt/goodix_cfg_group.bin:recovery/root/lib/firmware/goodix_cfg_group.bin \
    device/lenovo/J706F/prebuilt/goodix_cfg_group.bin:recovery/root/vendor/firmware/goodix_cfg_group.bin

# lpdumpd needs the framework Binder service manager even without FBE.
PRODUCT_COPY_FILES += \
    bootable/recovery/etc/init/servicemanager.rc:recovery/root/system/etc/init/servicemanager.rc

# Optional local calibration: RTC seconds and matching UTC epoch seconds.
# Never reuse the calibration from a different tablet.
ifneq ($(wildcard device/lenovo/J706F/prebuilt/j706f-rtc),)
PRODUCT_COPY_FILES += \
    device/lenovo/J706F/prebuilt/j706f-rtc:recovery/root/j706f-rtc
endif
PRODUCT_PACKAGES += j706f-fbe

PRODUCT_COPY_FILES += \
    device/lenovo/J706F/recovery/root/j706f-row.sha256:recovery/root/system/etc/j706f-row.sha256
PRODUCT_COPY_FILES += \
    device/lenovo/J706F/recovery/root/j706f-zui14.sha256:recovery/root/system/etc/j706f-zui14.sha256
PRODUCT_COPY_FILES += \
    device/lenovo/J706F/recovery/root/j706f-profiles.conf:recovery/root/system/etc/j706f-profiles.conf
PRODUCT_COPY_FILES += \
    device/lenovo/J706F/recovery/root/j706f-security.sh:recovery/root/system/etc/j706f-security.sh \
    device/lenovo/J706F/recovery/root/j706f-qseecomd.sh:recovery/root/system/etc/j706f-qseecomd.sh \
    device/lenovo/J706F/recovery/root/j706f-data.sh:recovery/root/system/etc/j706f-data.sh
PRODUCT_DEFAULT_PROPERTY_OVERRIDES += \
    ro.vendor.build.security_patch=2023-08-05
PRODUCT_PACKAGES += j706f-stage j706f-decrypt
PRODUCT_PACKAGES += update_engine_sideload
PRODUCT_PACKAGES += j706f-bootctl j706f-boot-hal
PRODUCT_PACKAGES += j706f-profile
PRODUCT_PACKAGES += j706f-wipe
