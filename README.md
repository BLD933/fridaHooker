# kFrida: Kernel-Level Dynamic Binary Instrumentation Engine

**kFrida** is an undetectable, kernel-level dynamic binary instrumentation (DBI) engine built on top of **KernelPatch (KPM)** for ARM64 Linux / Android kernels.

Unlike standard userspace hooking frameworks (Frida, Substrate, Xposed) that inject dynamic libraries (`.so`), overwrite PLT/GOT tables, or spin up in-process debugging threads, kFrida operates entirely from **EL1 (Kernel Space)**. It provides Frida-like capabilities (`Interceptor.attach`, `Interceptor.replace`, function tracing, syscall hooking, live memory inspection) without creating any userspace footprint.

---

## Architectural Highlights

### 1. In-Kernel Software Trampoline + XOL (Execute-Out-Of-Line)
- **Zero In-Process Thread Injection**: No threads are spawned inside the target application.
- **Trampoline Mechanism**: Functions are hooked by patching their first 4-byte instruction to `BRK #0x6000 + slot`. The trap is intercepted by a kernel-level hook on `do_debug_exception` (EC `0x3C`).
- **Execute-Out-Of-Line (XOL)**:
  - When a hook is hit in trace mode, `kFrida` redirects `pt_regs->pc` to a dedicated private executable slot holding the original instruction.
  - An atomic single-step (`user_enable_single_step` / `TIF_SINGLESTEP`, EC `0x32`) executes the original instruction in place without unpatching target `.text`.
  - On step completion, `regs->pc` lands safely back at `target_vaddr + 4`.
  - Avoids multithreading race conditions, thread stalls, and atomic-context memory writes.
- **SELinux Enforcing Compatibility**:
  - Anonymous `PROT_EXEC` mappings are blocked on Android under SELinux enforcing (`process:execmem`).
  - `kFrida` allocates file-backed executable pages (`MAP_PRIVATE` over existing system libraries like `libc.so`) via a short-lived kthread using `use_mm`/`unuse_mm`, providing private, writable, executable slots under strict SELinux rules.

### 2. Instruction Classifier Engine (`kf_emu.h`)
- Safety-first AArch64 instruction classifier designed to ensure instructions can run out-of-line without fixups.
- **Supported / Safe (`KF_CLS_STRAIGHT`)**:
  - ALU & Bitwise operations (`add`, `sub`, `and`, `orr`, `eor`, shifted/extended variants).
  - Register moves (`mov`, `movz`, `movn`, `movk`).
  - Bitfield extractions & sign extensions (`sxtw`, `sxtb`, `uxtb`, `lsl`, `lsr`, `asr`, `ubfx`, `sbfx`, `extr`).
  - Multiply & Divide (`madd`, `msub`, `mul`, `udiv`, `sdiv`).
  - Load/Store GPR immediate & pair forms (`ldr`, `str`, `ldp`, `stp`, `ldur`, `stur`).
  - Load/Store SIMD & Floating Point registers (`str d8, [sp, #-32]!`, `stp d8, d9`, `ldr q0`, etc. used in game loops and math engines).
  - Safe hints (`nop`, `bti`).
- **Refused (`KF_CLS_REFUSE` / `KF_CLS_BRANCH` / `KF_CLS_MEMPC`)**:
  - Control-flow jumps & calls (`b`, `bl`, `b.cond`, `cbz`, `cbnz`, `tbz`, `tbnz`).
  - Return instructions (`ret` - refused to preserve caller LR return integrity).
  - PC-relative addressing (`adr`, `adrp`, literal loads `ldr Xn, =label`).
  - Exclusive loads/stores and atomics (`ldxr`, `stxr`, `ldaxr`, `stlxr`, LSE `cas`, `swp`, `ldadd`).
  - System registers & exception generators (`svc`, `hvc`, `smc`, `brk`, `mrs`, `msr`).

### 3. Deep Target Inspection & Unpacked Library Detection
- **Map File Traversal (`/proc/<pid>/map_files/`)**:
  - Game protections (e.g. Appdome, Denuvo, custom packers) unpack native binaries, call `dlopen()`, and immediately `unlink()` the `.so` on disk to hide code from scanners.
  - `kfrida_cli inspect` bypasses filename obfuscation and `(deleted)` flags by reading through the kernel's virtual memory mappings.
  - Classifies executable regions into:
    - `[PAYLOAD / MAIN GAME ENGINE]` (Large decrypted game libraries, e.g. 67+ MB native pools).
    - `[UNPACKED / RUNTIME DECRYPTED]` (Unlinked loader modules).
    - `[APK FILE / EMBEDDED]` (Directly mapped uncompressed `.so` files).
    - `[ANON EXECUTABLE]` (JIT buffers, dynamic shellcode).
- **Export Table Parser**:
  - Automatically parses `.dynsym` and `.symtab` directly from `/proc/<pid>/map_files/` with symbol filtering.
  - Resolves virtual memory load biases (`PT_LOAD` virtual address vs. map start offset) for ASLR-accurate targeting.

### 4. Zero Footprint & Anti-Detection
- `TracerPid` in `/proc/<pid>/status` remains `0` at all times (no `ptrace` attachment).
- Does not inject alien `.so` libraries into the process namespace or open listening network sockets.
- The target process cannot detect hooks via standard thread enumeration or thread environment inspection.

---

## Repository Structure

```
/home/bld/fridaHooker/
├── kfrida.c            # KernelPatch Module (KPM) implementing kernel instrumentation, XOL, and control dispatch
├── kf_emu.h            # AArch64 instruction classifier for XOL validation
├── kpm_compat.c        # Symbol resolution compatibility bridge for KernelPatch
├── kfrida_cli.c        # Userspace controller CLI communicating with KPM via supercalls
├── test_target.c       # Verification target application for unit & integration testing
├── emu_test.c          # Classifier unit tests against disassembled machine-code vectors
├── fuzz_emu.py         # Differential fuzzing test against an AArch64 objdump oracle
├── prop.py             # Invariant property test over compiled ELF binaries
└── Makefile            # Build configuration for KPM module and arm64 targets
```

---

## Build Requirements

- **Target Architecture**: ARM64 (`aarch64-linux-gnu-` or Android NDK `aarch64-linux-android33-clang`)
- **Kernel Compatibility**: Linux Kernel 4.14, 4.19, 5.4, 5.10, 5.15+ (tested on Samsung / MediaTek MT6765 Android 13)
- **Framework**: KernelPatch / APatch (`KP_DIR=/home/bld/KernelPatch`)

### Compilation

```bash
cd /home/bld/fridaHooker

# Build KPM kernel module, test harness, and CLI binary
make KP_DIR=/home/bld/KernelPatch
```

This generates:
- `kfrida.kpm` (KernelPatch Module loadable via superkey)
- `kfrida_cli_arm64` (Statically linked ARM64 controller CLI)
- `test_target_arm64` (Test verification binary)

---

## Usage Guide

### 1. Load the Kernel Module
Using the configured superkey:
```bash
truncate <superkey> module load /data/local/tmp/kfrida.kpm
```

Verify the module is running in kernel space:
```bash
truncate <superkey> module list
# Output: kfrida
```

### 2. Inspect Target Processes & Obfuscated Libraries

List all modules in the target process (including unlinked / runtime-decrypted payloads):
```bash
/data/local/tmp/kfrida_cli inspect <pid>
```
*Example output:*
```text
========================================================================
     Process Code Inspection: PID 10880 (com.example.game)
========================================================================

[7] [PAYLOAD / MAIN GAME ENGINE]      0x7a8db2a000 - 0x7a91d57000  (67764 KB)
    Location: /data/data/com.example.game/.../5l7b58D5Sqy0GSIfOWZ8... (deleted)
    ELF: Yes | Exported Funcs: 2267 | JNI Methods: 172
    Sample Symbols: spAtlas_createFromFile, spAnimationState_update_legacy
    Quick Inspect:  /data/local/tmp/kfrida_cli symbols 10880 0x7a8db2a000
```

### 3. Discover Exported Symbols

Search symbols by module name, base address, or using built-in aliases (`payload`, `deleted`):
```bash
# List all symbols matching a filter in libc:
/data/local/tmp/kfrida_cli symbols <pid> libc pthread_create

# List symbols in the obfuscated main game payload:
/data/local/tmp/kfrida_cli symbols <pid> payload Java_
/data/local/tmp/kfrida_cli symbols <pid> 0x7a8db2a000 calculate
```

### 4. Function Hooking (`Interceptor.attach`)

Attach to the process:
```bash
/data/local/tmp/kfrida_cli -k <superkey> attach <pid>
```

Hook by **symbol**, **module offset**, or **absolute virtual address**:
```bash
# 1. By library and symbol name:
/data/local/tmp/kfrida_cli -k <superkey> hook-func <pid> libc.so!pthread_create

# 2. By unlinked payload and symbol:
/data/local/tmp/kfrida_cli -k <superkey> hook-func <pid> payload!spAtlas_createFromFile

# 3. By module relative offset (useful for unexported/stripped functions):
/data/local/tmp/kfrida_cli -k <superkey> hook-func <pid> payload+0x3dcc28c

# 4. By absolute address:
/data/local/tmp/kfrida_cli -k <superkey> hook-func <pid> 0x7a8fb2928c
```

### 5. Function Replacement & Return Spoofing (`Interceptor.replace`)

Skip the execution of a function body entirely and force a specific return value:
```bash
/data/local/tmp/kfrida_cli -k <superkey> skip-func <hex_vaddr> <retval>

# Example: force target_add to return 1234 without running its body:
/data/local/tmp/kfrida_cli -k <superkey> skip-func 0x5e4e435a9c 1234
```

Spoof return value on natural exit:
```bash
/data/local/tmp/kfrida_cli -k <superkey> spoof-func <hex_vaddr> <retval>
```

### 6. Live Event Streaming (Frida Console)

Stream captured function invocations (`x0..x3`, `lr`, `tgid`) in real time:
```bash
/data/local/tmp/kfrida_cli -k <superkey> monitor
```

Output:
```text
[*] Starting kFrida real-time event monitor. Press Ctrl+C to exit.

FUNC_ENTER addr=0x7a918f628c x0=0x7ffb648010 x1=0x0 x2=0x1 lr=0x7a8fb2110c tgid=10880 note=call
FUNC_ENTER addr=0x7a918f628c x0=0x7ffb648120 x1=0x0 x2=0x1 lr=0x7a8fb2110c tgid=10880 note=call
```

Inspect active hooks:
```bash
/data/local/tmp/kfrida_cli -k <superkey> list-func
```

### 7. Clean Detach & Unhooking

Remove individual hooks:
```bash
/data/local/tmp/kfrida_cli -k <superkey> unhook-func <hex_vaddr>
```

Detach and cleanly disarm all hooks across the process:
```bash
/data/local/tmp/kfrida_cli -k <superkey> detach
```
Restores all original instruction bytes in target memory. The target process continues running uninstrumented.
