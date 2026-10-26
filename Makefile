ifndef KP_DIR
    KP_DIR = ../KernelPatch
endif

# The C sources live in src/ and every executable this Makefile builds lands in $(BIN).
# VPATH lets the rules below keep naming the source plainly (`rdwatch.c`) while make
# finds it in src/ and resolves `$<` to the real path.
VPATH = src
BIN ?= bin

# Every executable this Makefile produces lands in $(BIN), and that is where the drivers
# and the shell scripts look for it. The .o and .kpm files stay in the root: they are link
# inputs, consumed by the next recipe, never pushed.
$(shell mkdir -p $(BIN))

CROSS_COMPILE ?= aarch64-linux-gnu-
KPM_CC = $(CROSS_COMPILE)gcc
HOST_CC ?= gcc

# Android NDK Clang for native ARM64 userspace binaries.
# Optional: if the NDK is absent we skip arm64 userspace binaries rather than
# failing the whole build (the KPMs and host tools still build).
NDK_BIN ?= /home/bld/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin
ANDROID_CC ?= $(NDK_BIN)/aarch64-linux-android33-clang
HAVE_ANDROID_CC := $(shell $(ANDROID_CC) --version >/dev/null 2>&1 && echo 1 || echo 0)

INCLUDE_DIRS := . include patch/include linux/include linux/arch/arm64/include linux/tools/arch/arm64/include
INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))

# -fno-jump-tables is REQUIRED: jump tables emit R_AARCH64_PREL32 data relocs,
# which the 0.13.3 KPM loader rejects on value overflow once a KP symbol
# (logkd etc.) is resolved to a kernel address. Verified on device: with the
# flag the framework's demo-inlinehook loads and hook_wrap2 fires; without it
# the loader dies with "overflow in relocation type 261".
KPM_CFLAGS := -O2 -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-common -mgeneral-regs-only -fno-builtin -mno-outline-atomics -fno-pic -fno-pie -mcmodel=small -fno-jump-tables -fno-stack-protector

all: kfrida.kpm genhook.kpm test_target kfrida_cli
ifeq ($(HAVE_ANDROID_CC),1)
all: arm64_bins
endif

# --- kh: hardware-breakpoint register sampler -------------------------------
# Static so it runs on device with no libc dependency.
khsample: khsample.c
	$(ANDROID_CC) -O2 -Wall -Wextra -static -o $(BIN)/$@ $<

# Build, push and make executable in one step.
.PHONY: kh kh-test
kh: khsample
	adb push $(BIN)/khsample /data/local/tmp/khsample
	adb shell su -c 'chmod 755 /data/local/tmp/khsample'

kh-test:
	python3 test_kh.py

kfrida.kpm: kfrida.o kpm_compat.o
	${KPM_CC} -r -o $@ $^

kuprobe.kpm: kuprobe.o
	${KPM_CC} -r -o $@ $^

kuprobe.o: kuprobe.c
	${KPM_CC} $(KPM_CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<

khwbp.kpm: khwbp.o
	${KPM_CC} -r -o $@ $^

khwbp.o: khwbp.c
	${KPM_CC} $(KPM_CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<

kregs.kpm: kregs.o
	${KPM_CC} -r -o $@ $^

kregs.o: kregs.c
	${KPM_CC} $(KPM_CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<

genhook.kpm: genhook.o
	${KPM_CC} -r -o $@ $^

genhook.o: genhook.c
	${KPM_CC} $(KPM_CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<

kfrida.o: kfrida.c
	${KPM_CC} $(KPM_CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<

kfshade.kpm: kfshade.o kpm_compat.o
	${KPM_CC} -r -o $@ $^

KPM_LAB_CFLAGS := ${KPM_CFLAGS} -DKSH_LAB_TASK_LOOKUP
kfshade_lab.o: kfshade.c
	${KPM_CC} ${KPM_LAB_CFLAGS} ${INCLUDE_FLAGS} -c -o $@ $<

kfshade_lab.kpm: kfshade_lab.o kpm_compat.o
	${KPM_CC} -r -o $@ $^

kfmile.kpm: kfmile.o kpm_compat.o
	${KPM_CC} -r -o $@ $^

kfshade.o: kfshade.c
	${KPM_CC} $(KPM_CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<

kfmile.o: kfmile.c
	${KPM_CC} $(KPM_CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<

shade_lab_arm64: shade_lab.c
	${ANDROID_CC} -O2 -Wall -o $(BIN)/$@ $<

kpm_compat.o: kpm_compat.c
	${KPM_CC} $(KPM_CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<

test_target: test_target.c
	${HOST_CC} -O2 -Wall -o $(BIN)/$@ $<

kfrida_cli: kfrida_cli.c
	${HOST_CC} -O2 -Wall -o $(BIN)/$@ $<

ifeq ($(HAVE_ANDROID_CC),1)
arm64_bins: src/test_target.c src/kfrida_cli.c hookerd_arm64 pt_fpsimd_arm64
	${ANDROID_CC} -O2 -Wall -o $(BIN)/test_target_arm64 src/test_target.c
	${ANDROID_CC} -O2 -Wall -o $(BIN)/kfrida_cli_arm64 src/kfrida_cli.c
	@echo "[+] arm64 userspace binaries built (NDK present)"

hookerd_arm64: hookerd.c
	${ANDROID_CC} -O2 -Wall -o $(BIN)/$@ $<
hookerd: hookerd_arm64
	cp $(BIN)/$< /data/local/tmp/hookerd 2>/dev/null || echo "[!] $@ not pushed: this host has no /data/local/tmp (fine unless you build on the device)" >&2

pt_fpsimd_arm64: pt_fpsimd.c
	${ANDROID_CC} -O2 -Wall -o $(BIN)/$@ $<
pt_fpsimd: pt_fpsimd_arm64
	cp $(BIN)/$< /data/local/tmp/pt_fpsimd 2>/dev/null || echo "[!] $@ not pushed: this host has no /data/local/tmp (fine unless you build on the device)" >&2

# The /proc/<pid>/mem pair. These are separate targets because the shot predictor
# drives them as a pair: read the rack, write an impulse, read it back, restore.
procwrite_arm64: procwrite.c
	${ANDROID_CC} -O2 -Wall -o $(BIN)/$@ $<
procwrite: procwrite_arm64
	cp $(BIN)/$< /data/local/tmp/procwrite 2>/dev/null || echo "[!] $@ not pushed: this host has no /data/local/tmp (fine unless you build on the device)" >&2

procread_arm64: tools/procread.c
	${ANDROID_CC} -O2 -Wall -o $(BIN)/$@ $<
procread: procread_arm64
	cp $(BIN)/$< /data/local/tmp/procread 2>/dev/null || echo "[!] $@ not pushed: this host has no /data/local/tmp (fine unless you build on the device)" >&2

# The hardware-breakpoint probe. Kept in the build because it was missing from
# it: out-of-tree rebuilds drifted and its 4th argument silently changed meaning.
rdwatch_arm64: rdwatch.c
	${ANDROID_CC} -O2 -Wall -o $(BIN)/$@ $<
rdwatch: rdwatch_arm64
	cp $(BIN)/$< /data/local/tmp/rdwatch 2>/dev/null || echo "[!] $@ not pushed: this host has no /data/local/tmp (fine unless you build on the device)" >&2

# These four were ALSO missing, which build_verify.sh is what made visible. Every one of
# them is pushed to the device by a driver, and not one had a make target, so `make`
# could not rebuild them and they could not be current by construction. The comment above
# rdwatch says exactly why they must be in the build -- "a probe that is not built by
# `make` is one whose binary can be older than its source, and an older binary that still
# works is indistinguishable from a correct one" -- and it had been written about a
# different probe than the four sitting next to it in the same directory.
#
# rdbt is the one that matters most: it walks the x29 frame chain inside the trap window,
# which is the only place that walk can happen at all, and a stale rdbt reports a frame
# chain from a version of the parser that no longer matches.
rdbt_arm64: rdbt.c
	${ANDROID_CC} -O2 -Wall -o $(BIN)/$@ $<
rdbt: rdbt_arm64
	cp $(BIN)/$< /data/local/tmp/rdbt 2>/dev/null || echo "[!] $@ not pushed: this host has no /data/local/tmp (fine unless you build on the device)" >&2

rdwatchd_arm64: rdwatchd.c
	${ANDROID_CC} -O2 -Wall -o $(BIN)/$@ $<
rdwatchd: rdwatchd_arm64
	cp $(BIN)/$< /data/local/tmp/rdwatchd 2>/dev/null || echo "[!] $@ not pushed: this host has no /data/local/tmp (fine unless you build on the device)" >&2

rdmulti_arm64: rdmulti.c
	${ANDROID_CC} -O2 -Wall -o $(BIN)/$@ $<
rdmulti: rdmulti_arm64
	cp $(BIN)/$< /data/local/tmp/rdmulti 2>/dev/null || echo "[!] $@ not pushed: this host has no /data/local/tmp (fine unless you build on the device)" >&2

rdsample_arm64: rdsample.c
	${ANDROID_CC} -O2 -Wall -o $(BIN)/$@ $<
rdsample: rdsample_arm64
	cp $(BIN)/$< /data/local/tmp/rdsample 2>/dev/null || echo "[!] $@ not pushed: this host has no /data/local/tmp (fine unless you build on the device)" >&2

# The trajectory samplers. These were the worst case of the rule above: NOT built, NOT
# in build_verify, and the one driver that needs readsnap (sample_traj.py) does not push
# it -- it checks for it and silently falls back to a ~2.5 Hz adb poll when it is absent.
# The run then writes a file that looks exactly like a trajectory. At 2.5 Hz a 2 s shot
# is five points; readsnap gives ~10.9 kHz. The instrument was missing and the output
# said nothing about it.
readsnap_arm64: readsnap.c
	${ANDROID_CC} -O2 -Wall -o $(BIN)/$@ $<
readsnap: readsnap_arm64
	cp $(BIN)/$< /data/local/tmp/readsnap 2>/dev/null || echo "[!] $@ not pushed: this host has no /data/local/tmp (fine unless you build on the device)" >&2

# readsnap16 takes 16 scattered addresses (argc 21) instead of one contiguous block;
# capture_real.py drives it. Same reasoning, same omission.
readsnap16_arm64: readsnap16.c
	${ANDROID_CC} -O2 -Wall -o $(BIN)/$@ $<
readsnap16: readsnap16_arm64
	cp $(BIN)/$< /data/local/tmp/readsnap16 2>/dev/null || echo "[!] $@ not pushed: this host has no /data/local/tmp (fine unless you build on the device)" >&2

# The thread scanner: one breakpoint per thread, counted in the kernel. Same reasoning
# as rdwatch above -- these drift if they are not in the build.
tidscan_arm64: tidscan.c
	${ANDROID_CC} -O2 -Wall -o $(BIN)/$@ $<
tidscan: tidscan_arm64
	cp $(BIN)/$< /data/local/tmp/tidscan 2>/dev/null || echo "[!] $@ not pushed: this host has no /data/local/tmp (fine unless you build on the device)" >&2

# The .text-free hook pair: onleave2 is the hook, pt_spin is the target it is verified
# against. In the build for the same reason as rdwatch above -- a probe that is not built
# by `make` is a probe whose binary is older than its source, and an older binary that
# still works is indistinguishable from a correct one until it silently does not.
# holdbyte rewrites one byte at ~460k writes/s, which is what lets a gate outrun a
# ~700 Hz engine. It was missing here for the same reason the four probes were: nothing
# rebuilt it, so a source fix could sit in the tree while the device ran the old binary.
# The gate is the one write path where "the old binary still works" is indistinguishable
# from "the gate is holding", because a gate that silently failed produces measurements of
# a CLOSED gate -- which is what this package exists to prevent.
holdbyte_arm64: holdbyte.c
	${ANDROID_CC} -O2 -Wall -o $(BIN)/$@ $<
holdbyte: holdbyte_arm64
	cp $(BIN)/$< /data/local/tmp/holdbyte 2>/dev/null || echo "[!] $@ not pushed: this host has no /data/local/tmp (fine unless you build on the device)" >&2

# The on-device heap walker: finds the object whose +0x4D0 is a shot object, reading
# /proc/PID/mem at native speed instead of one adb round trip per megabyte.
ctrlscan_arm64: ctrlscan.c
	${ANDROID_CC} -O2 -Wall -o $(BIN)/$@ $<
ctrlscan: ctrlscan_arm64
	cp $(BIN)/$< /data/local/tmp/ctrlscan 2>/dev/null || echo "[!] $@ not pushed: this host has no /data/local/tmp (fine unless you build on the device)" >&2

# ptrace_onleave is the older tracer behind hooker/ptraceleave.py, kept because it is what
# the .text-free write was first proven with. build_verify.sh flagged it as MISSING, which
# is the check working: the binary is pushed by name and nothing rebuilt it, so a fix to
# either the source or the Python could leave the device running a different program than
# the one in the tree.
ptrace_onleave_arm64: ptrace_onleave.c
	${ANDROID_CC} -O1 -g -Wall -o $(BIN)/$@ $<
ptrace_onleave: ptrace_onleave_arm64
	cp $(BIN)/$< /data/local/tmp/ptrace_onleave 2>/dev/null || echo "[!] $@ not pushed: this host has no /data/local/tmp (fine unless you build on the device)" >&2

onleave2: onleave2.c
	${ANDROID_CC} -O1 -g -Wall -o $(BIN)/$@ $<
pt_spin: pt_spin.c
	${ANDROID_CC} -O1 -g -Wall -o $(BIN)/$@ $<
pt_text: pt_text.c
	${ANDROID_CC} -O1 -g -Wall -o $(BIN)/$@ $<
# pt_tolerate asks whether the live game survives being traced -- the one unknown gating
# the NativeFunction route. In the build for the usual reason, plus one of its own: an
# unbuilt probe reports the OLD binary's answer, and here the answer is a single word
# ("SURVIVED") that is exactly what a stale build would keep saying.
pt_tolerate: pt_tolerate.c
	${ANDROID_CC} -O1 -g -Wall -o $(BIN)/$@ $<
# pt_call is the NativeFunction primitive: call an arbitrary address with our arguments and
# read the result, with no .text write. pt_target_call is its benign control -- four
# functions whose answers are arithmetic and therefore checkable in advance.
pt_call: pt_call.c
	${ANDROID_CC} -O1 -g -Wall -o $(BIN)/$@ $<
pt_target_call: pt_target_call.c
	${ANDROID_CC} -O1 -g -Wall -o $(BIN)/$@ $<
# pt_swaparr runs the engine's ball loop over an array of ours by breaking on the base
# load and setting x8, with NOTHING written to game memory -- no gate byte, no array,
# no struct. The alternative to the freeze/write/release protocol.
pt_swaparr: pt_swaparr.c
	${ANDROID_CC} -O1 -g -Wall -o $(BIN)/$@ $<

# The TEST FIXTURES.  btshape, btgated and btvia are the targets the parser and
# trap checks run against, and they were MISSING from the build for the same reason
# rdwatch was: nothing rebuilt them, so a fix to a fixture's source could sit in the
# tree while the device ran the old binary -- and an old binary that still works is
# indistinguishable from a correct one.
#
# btvia is the one with a POINTER FIELD, and it exists because the chase's second
# level needs one.  The device prints that level as "      +0x0 0x1234" -- offset and
# the raw bytes, with NO type token, unlike the first level -- so the two levels are
# different shapes, and only a fixture with a pointer can reach the second one at all.
# No other fixture can: btshape's struct has no pointer, and btgated's sink is a plain
# unsigned long with nothing to point at.
btvia_arm64: btvia.c
	${ANDROID_CC} -O1 -g -Wall -o $(BIN)/$@ $<
btvia: btvia_arm64
	cp $(BIN)/$< /data/local/tmp/btvia 2>/dev/null || echo "[!] $@ not pushed: this host has no /data/local/tmp (fine unless you build on the device)" >&2

btshape_arm64: btshape.c
	${ANDROID_CC} -O1 -g -Wall -o $(BIN)/$@ $<
btgated_arm64: btgated.c
	${ANDROID_CC} -O1 -g -Wall -o $(BIN)/$@ $<

speedhack_arm64.so: speedhack.c
	${ANDROID_CC} -shared -fPIC -O2 -Wall -Wextra -o $(BIN)/$@ $<

# In-process GLES2 aim overlay. No -l flags: GL entry points are resolved with
# dlopen+dlsym at runtime, so the only imports are libc symbols, which
# hooker.call.Call.load_so(symbols=("libc.so",)) resolves.
HUD_SRC := src/hud/hud_main.c src/hud/hud_log.c src/hud/hud_maps.c \
           src/hud/hud_hook.c src/hud/hud_scan.c src/hud/hud_solver.c \
           src/hud/hud_gl.c src/hud/hud_sim.c src/step_loop_payload.c
hud_arm64.so: $(HUD_SRC) src/hud/hud.h
	${ANDROID_CC} -shared -fPIC -O2 -Wall -Wextra -fno-stack-protector \
	  -fno-asynchronous-unwind-tables -fvisibility=hidden \
	  -o $(BIN)/$@ $(HUD_SRC)

fixtures: btvia_arm64 btshape_arm64 btgated_arm64

arm64_bins: procwrite_arm64 procread_arm64 rdwatch_arm64 rdwatchd_arm64 rdbt_arm64 \
            rdmulti_arm64 rdsample_arm64 tidscan_arm64 holdbyte_arm64 \
            ptrace_onleave_arm64 onleave2 pt_spin pt_text pt_tolerate \
            pt_call pt_target_call pt_swaparr btvia_arm64 btshape_arm64 btgated_arm64 \
            ctrlscan_arm64 speedhack_arm64.so hud_arm64.so
else
arm64_bins:
	@echo "[!] NDK not found at $(NDK_BIN) — skipping arm64 userspace binaries"
	@echo "[!] KPMs and host tools still build. Set NDK_BIN to rebuild these."
endif

clean:
	rm -f *.o *.kpm
	rm -rf $(BIN)

.PHONY: all clean arm64_bins

kprobe.kpm: kprobe.o
	${KPM_CC} -r -o $@ $^

kprobe.o: kprobe.c
	${KPM_CC} $(KPM_CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<
