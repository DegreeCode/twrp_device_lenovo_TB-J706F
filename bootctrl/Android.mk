LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_MODULE := android.hardware.boot@1.0-impl-j706f
LOCAL_MODULE_TAGS := optional
LOCAL_MULTILIB := 64
LOCAL_MODULE_PATH := $(TARGET_RECOVERY_ROOT_OUT)/system/lib64/hw
LOCAL_SRC_FILES := BootControl.cpp
LOCAL_CPPFLAGS := -Wall -Wextra -Werror -std=c++17
LOCAL_C_INCLUDES := external/boringssl/src/include
LOCAL_SHARED_LIBRARIES := android.hardware.boot@1.0 android.hardware.boot@1.1 \
    android.hardware.boot@1.2 libhidlbase libutils liblog libz liblp libbase libcrypto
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
LOCAL_SHARED_LIBRARIES := android.hardware.gatekeeper@1.0 android.hardware.keymaster@4.0 libfscrypttwrp libbinder_ndk libhidlbase libutils libcutils
include $(BUILD_EXECUTABLE)

# Test-only binary. Build on demand and inject into the diskless guest.
# Never link the software implementation into recovery or register it as a HAL.
include $(CLEAR_VARS)
LOCAL_MODULE := j706f-lab-gatekeeper
LOCAL_MODULE_TAGS := tests
LOCAL_MULTILIB := 64
LOCAL_SRC_FILES := LabGatekeeper.cpp
LOCAL_C_INCLUDES := hardware/interfaces/gatekeeper/1.0/software external/scrypt/lib/crypto
LOCAL_SHARED_LIBRARIES := libgatekeeper libcrypto libbase liblog libcutils
LOCAL_STATIC_LIBRARIES := libscrypt_static
include $(BUILD_EXECUTABLE)

include $(CLEAR_VARS)
LOCAL_MODULE := j706f-bootctl
LOCAL_MODULE_TAGS := optional
LOCAL_MULTILIB := 64
LOCAL_MODULE_PATH := $(TARGET_RECOVERY_ROOT_OUT)/system/bin
LOCAL_SRC_FILES := BootCtlTool.cpp
LOCAL_CPPFLAGS := -Wall -Wextra -Werror -std=c++17
LOCAL_SHARED_LIBRARIES := android.hardware.boot@1.0 android.hardware.boot@1.1 \
    android.hardware.boot@1.2 libhidlbase libutils liblog libz liblp libbase
include $(BUILD_EXECUTABLE)

include $(CLEAR_VARS)
LOCAL_MODULE := j706f-stage
LOCAL_MODULE_TAGS := optional
LOCAL_MULTILIB := 64
LOCAL_MODULE_PATH := $(TARGET_RECOVERY_ROOT_OUT)/system/bin
LOCAL_SRC_FILES := StageMedia.cpp
LOCAL_CPPFLAGS := -Wall -Wextra -Werror -std=c++17
LOCAL_SHARED_LIBRARIES := libbase libcutils
include $(BUILD_EXECUTABLE)

include $(CLEAR_VARS)
LOCAL_MODULE := j706f-decrypt
LOCAL_MODULE_TAGS := optional
LOCAL_MULTILIB := 64
LOCAL_MODULE_PATH := $(TARGET_RECOVERY_ROOT_OUT)/system/bin
LOCAL_SRC_FILES := DecryptData.cpp
LOCAL_C_INCLUDES := $(LOCAL_PATH) external/sqlite/dist
LOCAL_CPPFLAGS := -Wall -Wextra -Werror -std=c++17
LOCAL_SHARED_LIBRARIES := android.hardware.gatekeeper@1.0 android.hardware.keymaster@4.0 \
    libhidlbase libutils libcutils libbase libcrypto libsqlite.recovery
include $(BUILD_EXECUTABLE)

include $(CLEAR_VARS)
LOCAL_MODULE := j706f-profile
LOCAL_MODULE_TAGS := optional
LOCAL_MULTILIB := 64
LOCAL_MODULE_PATH := $(TARGET_RECOVERY_ROOT_OUT)/system/bin
LOCAL_SRC_FILES := ProfileTool.cpp
LOCAL_CPPFLAGS := -Wall -Wextra -Werror -std=c++17
LOCAL_C_INCLUDES := $(LOCAL_PATH)
include $(BUILD_EXECUTABLE)

include $(CLEAR_VARS)
LOCAL_MODULE := j706f-wipe
LOCAL_MODULE_TAGS := optional
LOCAL_MULTILIB := 64
LOCAL_MODULE_PATH := $(TARGET_RECOVERY_ROOT_OUT)/system/bin
LOCAL_SRC_FILES := WipeTool.cpp
LOCAL_CPPFLAGS := -Wall -Wextra -Werror -std=c++17
LOCAL_C_INCLUDES := $(LOCAL_PATH) external/boringssl/src/include
LOCAL_SHARED_LIBRARIES := libcrypto
include $(BUILD_EXECUTABLE)
