# kFrida: Kernel-Level Frida for Userspace Instrumentation

**kFrida** is a kernel-level dynamic binary instrumentation (DBI) engine built on top of the **KernelPatch** (KPM) framework. Unlike standard userspace instrumentation tools (Frida, Substrate) that inject an in-process dynamic library (`.so`) and modify memory with trampolines (`b` or `ldr pc`), kFrida operates entirely from **EL1 / Ring 0 (Kernel Space)**.

## Core Capabilities

- **Zero Userspace Footprint**:
  - `TracerPid` in `/proc/<pid>/status` remains `0`.
  - `/proc/<pid>/maps` contains no injected `.so` libraries, anonymous executable hooks, or alien pages.
  - Target process memory remains pristine — memory checksums against disk binaries remain identical.
- **EL1 Hardware Breakpoint Engine**:
  - Sets CPU debug registers (`DBGBVR<n>_EL1` / `DBGBCR<n>_EL1`) configured with `PMC=0b10` to trap exclusively on EL0 execution of target functions.
  - Intercepts hardware traps at EL1, accesses `pt_regs` (`x0..x7`, `pc`, `lr`), steps over target instructions via `PSTATE.SS`, and resumes execution.
- **Syscall Interception & Tampering (Interceptor API)**:
  - Hooks any syscall for targeted processes (`current->tgid == target_tgid`).
  - Supports `onEnter` (argument inspection / modification) and `onLeave` (return value spoofing).
  - Supports `skip_origin` to prevent original syscall execution and inject arbitrary return values (e.g. anti-debug / ptrace bypass).
- **Kernel-Level Memory Access (`Memory.read` / `Memory.write`)**:
  - Safely reads and patches target process memory from kernel space via `compat_copy_to_user` and `compat_strncpy_from_user`.
- **Lockless Event Ring Buffer**:
  - In-kernel circular ring buffer that streams function and syscall traces to userspace in real time without blocking.

---

## File Structure

```
/home/bld/fridaHooker/
├── Makefile          # Unified build script for kfrida.kpm, test_target, and kfrida_cli
├── kfrida.c          # KernelPatch Module (KPM) source implementing kernel instrumentation
├── kfrida_cli.c      # Userspace CLI controller communicating via Supercall
├── test_target.c     # Target demo application for verification
└── README.md         # Documentation and architecture guide
```

---

## Building

```bash
cd /home/bld/fridaHooker
make KP_DIR=/home/bld/KernelPatch
```

This compiles:
1. `kfrida.kpm` - The ARM64 KernelPatch loadable module.
2. `test_target` - Native test process with function calls and file opens.
3. `kfrida_cli` - Controller CLI.

---

## Usage Workflow

### 1. Load the Kernel Module
On a device running KernelPatch:
```bash
# Load kfrida into the running kernel
kp module load /path/to/kfrida.kpm
```

### 2. Start the Target Process
```bash
./test_target
# Output: PID: 1234, calculate_secret(5, 7) = 77
```

### 3. Inspect Modules (Like `Process.enumerateModules()`)
```bash
./kfrida_cli modules 1234
```

### 4. Attach to Target Process
```bash
./kfrida_cli attach 1234
```

### 5. Hook System Calls (e.g., `openat` = 56 on ARM64)
```bash
./kfrida_cli hook-sc 56
```

### 6. Spoof Return Value or Bypass Anti-Debug
```bash
# Spoof syscall return value to 0
./kfrida_cli spoof-ret 56 0

# Or skip execution entirely with return value 0
./kfrida_cli skip-call 56 0
```

### 7. Monitor Events in Real Time (Like Frida CLI)
```bash
./kfrida_cli monitor
```

### 8. Detach and Cleanup
```bash
./kfrida_cli detach
```
