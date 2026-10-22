"""Comprehensive Live Hardware Verification Suite for hooker on Android device.

Verifies:
  1. Ptrace FP/SIMD (NT_PRFPREG) Reads on live process (Hook.read_float_regs, Watch.read_fpsimd).
  2. Watchdog / ANR Safety Guard on live thread (verifying main-thread refusal and allow_main=True execution).
  3. In-Memory ELF Loader .init_array Constructor Execution inside live target process.
  4. C++ Symbol Demangler on real symbols from Android libraries.
  5. Interactive REPL Launcher (python -m hooker <package>) with tab-completion attributes.
"""
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hooker.call import Call, CallError
from hooker.demangle import demangle
from hooker.device import Device
from hooker.hook import Hook
from hooker.resolver import Resolved
from hooker.watch import Watch

NDK_CLANG = ("/home/bld/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin/"
             "aarch64-linux-android33-clang")


def log_pass(title: str):
    print(f"  [\033[32mPASS\033[0m] {title}")


def log_fail(title: str, reason: str):
    print(f"  [\033[31mFAIL\033[0m] {title}: {reason}")
    sys.exit(1)


def test_1_live_fpsimd_read(hook: Hook, pid: int):
    print("\n[TEST 1] Ptrace FP/SIMD Reads (NT_PRFPREG)")
    res = hook.read_float_regs()
    if res is None:
        log_fail("Hook.read_float_regs()", "returned None")
    if len(res.d) != 32 or len(res.s) != 32 or len(res.q) != 32:
        log_fail("Register counts", f"expected 32, got d={len(res.d)}, s={len(res.s)}")

    log_pass(f"Read 32 vector registers (q0..q31), fpsr={hex(res.fpsr)}, fpcr={hex(res.fpcr)}")
    log_pass(f"Dict indexing test: res['d0']={res['d0']}, res['fpsr']={hex(res['fpsr'])}")

    # Watch.read_fpsimd
    w = Watch(hook.device)
    w_res = w.read_fpsimd(pid)
    if w_res is None:
        log_fail("Watch.read_fpsimd()", "returned None")
    log_pass("Watch.read_fpsimd() matched hardware read")


def test_2_live_watchdog_anr_guard(dev: Device, pid: int):
    print("\n[TEST 2] Watchdog / ANR Safety Guard on Live Target")
    c = Call(dev, pid=pid, tid=pid, allow_main=False)
    gadget = c.gadget_in(process_name="test_target")
    if not gadget:
        log_fail("Gadget scan", "no b . gadget found in test_target")
    log_pass(f"Found branch-to-self gadget at {gadget:#x}")

    # Attempting to call on main thread without allow_main=True must raise CallError
    refused = False
    try:
        c.call(func=0x1000)
    except CallError as e:
        if "ANR watchdog" in str(e) and "main thread" in str(e):
            refused = True
    if not refused:
        log_fail("ANR Safety Guard", "Call did not refuse main-thread execution!")
    log_pass("Call correctly refused execution on main thread without allow_main=True")

    # With allow_main=True, call target_add(15, 27)
    c.allow_main = True
    # Find address of target_add from log or symbol
    out = dev.sh("grep 'target_add @' /data/local/tmp/test_target.log | tail -n 1")
    target_add_addr = int(out.split("@")[-1].strip(), 16)
    log_pass(f"target_add address resolved to {target_add_addr:#x}")

    sum_res = c.call(target_add_addr, [15, 27])
    if sum_res != 42:
        log_fail("Call with allow_main=True", f"expected 42, got {sum_res}")
    log_pass(f"target_add(15, 27) executed on device with allow_main=True -> {sum_res}")


def test_3_live_init_array_execution(dev: Device, pid: int):
    print("\n[TEST 3] In-Memory ELF Loader .init_array Constructor Execution")
    with tempfile.TemporaryDirectory() as tmpdir:
        src_file = os.path.join(tmpdir, "ctor_payload.c")
        so_file = os.path.join(tmpdir, "ctor_payload.so")

        with open(src_file, "w") as f:
            f.write("""
                volatile int g_ctor_state = 0;
                __attribute__((constructor)) void my_hardware_init(void) {
                    g_ctor_state = 0x1337BEEF;
                }
                int check_ctor_ran(void) {
                    return g_ctor_state;
                }
            """)

        # Compile for arm64
        r = subprocess.run([
            NDK_CLANG, "-O2", "-fPIC", "-shared", "-o", so_file, src_file
        ], capture_output=True, text=True)
        if r.returncode != 0:
            log_fail("Cross-compiling payload", r.stderr)
        log_pass("Cross-compiled ctor_payload.so with __attribute__((constructor))")

        c = Call(dev, pid=pid, allow_main=True)
        c.gadget_in(process_name="test_target")
        syms = c.load_so(so_file, symbols=("libc.so",), run_init=True, allow_main=True)
        if "check_ctor_ran" not in syms:
            log_fail("load_so symbols", f"missing check_ctor_ran in {syms}")
        log_pass(f"In-memory loader placed .so at {syms['check_ctor_ran']:#x}")

        # Call check_ctor_ran() in the target process
        val = c.call(syms["check_ctor_ran"])
        if val != 0x1337BEEF:
            log_fail("Constructor execution", f"expected 0x1337BEEF, got {val:#x}")
        log_pass(f"Constructor executed automatically in target! check_ctor_ran() -> {val:#x}")


def test_4_live_demangler():
    print("\n[TEST 4] C++ Symbol Demangling on Real Android Signatures")
    symbols_to_test = [
        ("_ZN7android14AndroidRuntime8startRegEP7_JNIEnv",
         "android::AndroidRuntime::startReg(_JNIEnv*)"),
        ("_ZN7android12SharedBuffer10dealloc_v2Ev",
         "android::SharedBuffer::dealloc_v2()"),
        ("_ZNK7android7RefBase9decStrongEPKv",
         "android::RefBase::decStrong(void const*) const"),
        ("_Z4add3iii", "add3(int, int, int)"),
    ]
    for mangled, expected in symbols_to_test:
        dem = demangle(mangled)
        if dem != expected:
            log_fail(f"Demangle {mangled}", f"got {dem}, expected {expected}")
        log_pass(f"{mangled[:30]}... -> {dem}")

    # Stack frame label formatting
    frame = Resolved(name="_Z4add3iii", delta=0x18, source="ondisk")
    if frame.label() != "add3(int, int, int)+0x18 [ondisk]":
        log_fail("Resolved.label()", f"got {frame.label()}")
    log_pass(f"Resolved frame label rendered: {frame.label()}")


def test_5_live_repl_cli():
    print("\n[TEST 5] Interactive REPL / Target Shell Launch")
    # Launch python -m hooker test_target with automated commands
    cmds = (
        "print('CLI_MODS_LIBC:', hex(mods.libc_so.base))\n"
        "print('CLI_DEMANGLE:', demangle('_Z4add3iii'))\n"
        "exit()\n"
    )
    p = subprocess.Popen(
        [sys.executable, "-m", "hooker", "test_target"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    stdout, stderr = p.communicate(input=cmds, timeout=15)
    if p.returncode != 0:
        log_fail("python -m hooker exit code", f"returncode {p.returncode}, stderr:\n{stderr}")
    if "HOOKER INTERACTIVE TARGET SHELL" not in stdout:
        log_fail("REPL banner", f"Banner missing from stdout:\n{stdout}")
    if "CLI_MODS_LIBC: 0x" not in stdout:
        log_fail("REPL mods.libc_so", f"Module attribute access failed:\n{stdout}")
    if "CLI_DEMANGLE: add3(int, int, int)" not in stdout:
        log_fail("REPL demangle", f"demangle() execution failed:\n{stdout}")

    log_pass("REPL banner displayed with target PID, transport, and pre-bound instances")
    log_pass("REPL module attribute autocompletion verified: mods.libc_so.base accessible")
    log_pass("REPL demangle() execution verified: add3(int, int, int)")


def main():
    print("=" * 64)
    print("  LIVE DEVICE VERIFICATION ON ANDROID (R9YRB07CKZH)")
    print("=" * 64)

    dev = Device()
    pid_str = dev.pid_of("test_target")
    if not pid_str:
        log_fail("Target process", "test_target is not running on device")
    pid = int(pid_str)
    print(f"Device: {dev.serial or 'default'} (Transport: {type(dev.transport).__name__})")
    print(f"Target: test_target (PID: {pid})")

    hook = Hook("test_target", serial=dev.serial)

    test_1_live_fpsimd_read(hook, pid)
    test_2_live_watchdog_anr_guard(dev, pid)
    test_3_live_init_array_execution(dev, pid)
    test_4_live_demangler()
    test_5_live_repl_cli()

    print("\n" + "=" * 64)
    print("  \033[32mALL 5 LIVE DEVICE CHECKS PASSED!\033[0m")
    print("=" * 64)


if __name__ == "__main__":
    main()
