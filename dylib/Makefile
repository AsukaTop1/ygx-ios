//
//  Makefile —— theos 工程（产出一个独立 .dylib）
//
//  本地 macOS:
//      export THEOS=~/theos
//      make clean && make
//      -> .theos/obj/libygx.dylib
//
//  Windows 用户走 .github/workflows/build-dylib.yml（GitHub Actions 免费 macOS runner）
//
TARGET = iphone:clang:latest:15.0
ARCHS  = arm64 arm64e

LIBRARY_NAME = libygx
libygx_FILES = \
	YGXMain.m \
	YGXPlatform.m \
	YGXMachO.m \
	YGXPython.m \
	YGXConfig.m \
	YGXOverlay.m

libygx_FRAMEWORKS = Foundation UIKit CoreGraphics QuartzCore
libygx_CFLAGS = -fobjc-arc -I$(THEOS_PROJECT_DIR) -Wno-unused-function \
                -Wno-deprecated-declarations -O2
libygx_LDFLAGS = -undefined dynamic_lookup

include $(THEOS_MAKE_PATH)/library.mk

# 便捷目标：编完把 dylib 拷到 build/
after-all::
	@mkdir -p $(THEOS_PROJECT_DIR)/../build
	@cp -f $(THEOS_OBJ_DIR)/libygx.dylib $(THEOS_PROJECT_DIR)/../build/ 2>/dev/null || true
	@echo "[ygx] dylib -> build/libygx.dylib"
