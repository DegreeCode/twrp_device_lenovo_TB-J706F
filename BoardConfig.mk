DEVICE_PATH := device/lenovo/J706F
TARGET_ARCH := arm64
TARGET_ARCH_VARIANT := armv8-a
TARGET_CPU_ABI := arm64-v8a
TARGET_CPU_VARIANT := generic
TARGET_2ND_ARCH := arm
TARGET_2ND_ARCH_VARIANT := armv8-a
TARGET_2ND_CPU_ABI := armeabi-v7a
TARGET_2ND_CPU_ABI2 := armeabi
TARGET_2ND_CPU_VARIANT := generic
TARGET_NO_BOOTLOADER := true
TARGET_BOARD_PLATFORM := sm6150
TARGET_BOOTLOADER_BOARD_NAME := sm6150
TARGET_USES_UEFI := true

# S630601 ROW recovery header v2. Keep the DTBO within recovery.
TARGET_PREBUILT_KERNEL := $(DEVICE_PATH)/prebuilt/kernel
BOARD_PREBUILT_DTBIMAGE_DIR := $(DEVICE_PATH)/prebuilt/dtb
BOARD_PREBUILT_DTBOIMAGE := $(DEVICE_PATH)/prebuilt/recovery_dtbo
BOARD_INCLUDE_RECOVERY_DTBO := true
BOARD_INCLUDE_DTB_IN_BOOTIMG := true
BOARD_KERNEL_IMAGE_NAME := Image.gz
BOARD_KERNEL_PAGESIZE := 4096
BOARD_KERNEL_BASE := 0x00000000
BOARD_BOOT_HEADER_VERSION := 2
BOARD_MKBOOTIMG_ARGS += --header_version $(BOARD_BOOT_HEADER_VERSION) \
    --kernel_offset 0x00008000 --ramdisk_offset 0x01000000 \
    --tags_offset 0x00000100 --dtb_offset 0x01f00000 --second_offset 0
BOARD_KERNEL_CMDLINE := console=ttyMSM0,115200n8 androidboot.hardware=qcom androidboot.console=ttyMSM0 androidboot.memcg=1 lpm_levels.sleep_disabled=1 video=vfb:640x400,bpp=32,memsize=3072000 msm_rtb.filter=0x237 service_locator.enable=1 swiotlb=1 androidboot.usbcontroller=a600000.dwc3 earlycon=msm_geni_serial,0x880000 loop.max_part=7
BOARD_BOOTIMAGE_PARTITION_SIZE := 67108864
BOARD_RECOVERYIMAGE_PARTITION_SIZE := 100663296
BOARD_FLASH_BLOCK_SIZE := 262144
BOARD_AVB_ENABLE := true
BOARD_USES_RECOVERY_AS_BOOT := false
TARGET_RECOVERY_FSTAB := $(DEVICE_PATH)/recovery/recovery.fstab
TARGET_RECOVERY_PIXEL_FORMAT := RGBX_8888
TARGET_COPY_OUT_VENDOR := vendor
BOARD_VENDORIMAGE_FILE_SYSTEM_TYPE := ext4
TARGET_USERIMAGES_USE_EXT4 := true
TARGET_USERIMAGES_USE_F2FS := true
# Use the ROW kernel exFAT driver and the userspace NTFS driver.
TW_NO_EXFAT_FUSE := true
TW_INCLUDE_NTFS_3G := true
TW_THEME := landscape_hdpi
TW_EXTRA_LANGUAGES := true
TW_BRIGHTNESS_PATH := /sys/class/backlight/panel0-backlight/brightness
TW_MAX_BRIGHTNESS := 255
TW_DEFAULT_BRIGHTNESS := 200
TW_CUSTOM_CPU_TEMP_PATH := /sys/class/thermal/thermal_zone24/temp
TW_EXCLUDE_TWRPAPP := true
TW_EXCLUDE_DEFAULT_USB_INIT := true
# Match the two S630601 LP groups on the shared 12 GiB super device.
BOARD_SUPER_PARTITION_SIZE := 12884901888
BOARD_SUPER_PARTITION_GROUPS := qti_dynamic_partitions
BOARD_QTI_DYNAMIC_PARTITIONS_SIZE := 6438256640
BOARD_QTI_DYNAMIC_PARTITIONS_PARTITION_LIST := system system_ext product vendor

# Use only the recovery fstab. Do not import data or metadata from Android.
TW_SKIP_ADDITIONAL_FSTAB := true
TW_EXCLUDE_APEX := true
TW_INCLUDE_FASTBOOTD := true
TARGET_RECOVERY_DEVICE_MODULES += android.hardware.boot@1.0-impl-j706f
TW_INCLUDE_LPDUMP := true
TW_EXCLUDE_LPTOOLS := true
TW_NO_SCREEN_BLANK := true
TW_DEVICE_VERSION := J706F-v1.0.2
# Match S630601 ROW boot header and Keymaster 4.0 OS/patchlevel configuration.
PLATFORM_VERSION := 11
PLATFORM_VERSION_LAST_STABLE := $(PLATFORM_VERSION)
PLATFORM_SECURITY_PATCH := 2023-08-05
VENDOR_SECURITY_PATCH := $(PLATFORM_SECURITY_PATCH)
TARGET_RECOVERY_DEVICE_MODULES += j706f-fbe

# Resolve the S630601 service ABI from platform libraries. The service
# executables and Qualcomm implementations remain on read-only vendor.
J706F_SECURITY_LIBS := android.hardware.gatekeeper@1.0 android.hardware.keymaster@3.0 \
    android.hardware.keymaster@4.0 android.hardware.keymaster@4.1 \
    android.hidl.allocator@1.0 android.hidl.memory@1.0 android.hidl.memory.token@1.0 libhidlmemory libion
TW_RECOVERY_ADDITIONAL_RELINK_LIBRARY_FILES += $(foreach name,$(J706F_SECURITY_LIBS),$(TARGET_OUT_SHARED_LIBRARIES)/$(name).so)
TARGET_RECOVERY_DEVICE_MODULES += $(J706F_SECURITY_LIBS) libxml2.recovery libsqlite.recovery
TARGET_RECOVERY_DEVICE_MODULES += j706f-stage j706f-decrypt
