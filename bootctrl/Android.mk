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

# Read-only capability probe. No Android credential or key retrieval.
include $(CLEAR_VARS)
LOCAL_MODULE := j706f-fbe
LOCAL_MODULE_TAGS := optional
LOCAL_MULTILIB := 64
LOCAL_MODULE_PATH := $(TARGET_RECOVERY_ROOT_OUT)/system/bin
LOCAL_SRC_FILES := FbeStatus.cpp
LOCAL_CPPFLAGS := -Wall -Wextra -Werror -std=c++17
LOCAL_C_INCLUDES := frameworks/native/libs/binder/ndk/include_platform
LOCAL_SHARED_LIBRARIES := libfscrypttwrp libbinder_ndk libhidlbase libutils libcutils
include $(BUILD_EXECUTABLE)
