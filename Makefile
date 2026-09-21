ifndef KP_DIR
    KP_DIR = ../KernelPatch
endif

CROSS_COMPILE ?= aarch64-linux-gnu-
KPM_CC = $(CROSS_COMPILE)gcc
HOST_CC ?= gcc

# Android NDK Clang for native ARM64 userspace binaries
NDK_BIN ?= /home/bld/Android/Sdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/linux-x86_64/bin
ANDROID_CC ?= $(NDK_BIN)/aarch64-linux-android33-clang

INCLUDE_DIRS := . include patch/include linux/include linux/arch/arm64/include linux/tools/arch/arm64/include
INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))

KPM_CFLAGS := -O2 -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-common -mgeneral-regs-only -fno-builtin -mno-outline-atomics

all: kfrida.kpm test_target kfrida_cli arm64_bins

kfrida.kpm: kfrida.o kpm_compat.o
	${KPM_CC} -r -o $@ $^

kfrida.o: kfrida.c
	${KPM_CC} $(KPM_CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<

kfshade.kpm: kfshade.o kpm_compat.o
	${KPM_CC} -r -o $@ $^

kfmile.kpm: kfmile.o kpm_compat.o
	${KPM_CC} -r -o $@ $^

kfshade.o: kfshade.c
	${KPM_CC} $(KPM_CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<

kfmile.o: kfmile.c
	${KPM_CC} $(KPM_CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<

shade_lab_arm64: shade_lab.c
	${ANDROID_CC} -O2 -Wall -o $@ $<

kpm_compat.o: kpm_compat.c
	${KPM_CC} $(KPM_CFLAGS) -c -o $@ $<

test_target: test_target.c
	${HOST_CC} -O2 -Wall -o $@ $<

kfrida_cli: kfrida_cli.c
	${HOST_CC} -O2 -Wall -o $@ $<

arm64_bins: test_target.c kfrida_cli.c
	${ANDROID_CC} -O2 -Wall -o test_target_arm64 test_target.c
	${ANDROID_CC} -O2 -Wall -o kfrida_cli_arm64 kfrida_cli.c

clean:
	rm -f *.o *.kpm test_target kfrida_cli test_target_arm64 kfrida_cli_arm64

.PHONY: all clean arm64_bins
