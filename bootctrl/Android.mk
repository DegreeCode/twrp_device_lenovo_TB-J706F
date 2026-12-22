LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_MODULE := android.hardware.boot@1.0-impl-j706f
LOCAL_MODULE_TAGS := optional
LOCAL_MULTILIB := 64
LOCAL_MODULE_PATH := $(TARGET_RECOVERY_ROOT_OUT)/system/lib64/hw
LOCAL_SRC_FILES := BootControl.cpp
LOCAL_CPPFLAGS := -Wall -Wextra -Werror -std=c++17
LOCAL_SHARED_LIBRARIES := android.hardware.boot@1.0 android.hardware.boot@1.1 \
    android.hardware.boot@1.2 libhidlbase libutils liblog libz liblp libbase
include $(BUILD_SHARED_LIBRARY)
