ARCHS = arm64 arm64e
TARGET = iphone:clang:latest:15.0
INSTALL_TARGET_PROCESSES = Snapchat

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = snapspoof

snapspoof_FILES = Tweak.mm fishhook/fishhook.c
snapspoof_CFLAGS = -fobjc-arc -Wno-deprecated-declarations
snapspoof_FRAMEWORKS = UIKit Foundation Security

include $(THEOS_MAKE_PATH)/tweak.mk
