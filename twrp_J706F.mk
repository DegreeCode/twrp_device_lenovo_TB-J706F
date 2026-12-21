$(call inherit-product, $(SRC_TARGET_DIR)/product/core_64_bit.mk)
$(call inherit-product, $(SRC_TARGET_DIR)/product/aosp_base.mk)
$(call inherit-product, vendor/twrp/config/common.mk)

PRODUCT_NAME := twrp_J706F
PRODUCT_DEVICE := J706F
PRODUCT_BRAND := Lenovo
PRODUCT_MANUFACTURER := Lenovo
PRODUCT_MODEL := Lenovo TB-J706F
PRODUCT_RELEASE_NAME := J706F
PRODUCT_USE_DYNAMIC_PARTITIONS := true
PRODUCT_BUILD_SUPER_PARTITION := false
PRODUCT_COPY_FILES += \
    device/lenovo/J706F/recovery/root/init.recovery.qcom.rc:recovery/root/init.recovery.qcom.rc
