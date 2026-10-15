# kh — hardware-breakpoint register sampling

Plant an execute breakpoint on any address in a running Android arm64 process
and stream the captured register state into Python.

Nothing in the target's `.text` is modified — a hardware breakpoint programs
only the debug registers — and no signal is delivered to the target, so the
process cannot observe the hook.

```
import kh

sess = kh.attach("com.example.game")
sess.deploy_agent()                      # once: pushes the on-device sampler

addr = sess.base() + 0x2c4881c           # engine offset
bp = sess.breakpoint(addr, ["x0", "x19"], secs=5)
for sample in bp:
    print(hex(sample.ip), hex(sample["x0"]))
```

## Install

```
make kh            # build khsample and push it to the device
pip install -e .   # host package + `kh` command
```

The Makefile's default `NDK_BIN` points at NDK 28.2. If that is not installed,
override it:

```
make NDK_BIN=/path/to/ndk/toolchains/llvm/prebuilt/linux-x86_64/bin kh
```

## CLI

```
kh attach      -p com.example.game      # pid, base, arming thread
kh threads     -p com.example.game      # threads by CPU time
kh base        -p com.example.game
kh read        -p com.example.game -a 0x... -l 64
kh breakpoint  -p com.example.game -a 0x2c4881c --base -r x0,x19 -d 5 -n 100
kh deploy                                # push the sampler only
```

## How it works

There is no Python on the device, so the host drives a small static arm64
binary over adb:

- `khsample.c` calls `perf_event_open(PERF_TYPE_BREAKPOINT)`, polls the mmap
  ring, and prints one `SAMPLE` line per hit.
- `kh/agent.py` runs it and parses the lines.

## Traps this handles

Each of these cost real debugging time; they are the reason the code looks the
way it does.

**Breakpoints are per-thread.** `perf_event_open`'s pid field is a **tid**.
Passing a pid that is really a tgid is accepted and silently records zero
hits. `Session.tid` resolves the busiest thread automatically.

**Breakpoints on uid-0 processes always read 0.** The kernel skips scheduling
them. Test harnesses must run as a normal user.

**`sample_period` must be non-zero.** With `period=0` the event is
counting-only and never writes a record to the ring at all.

**The ring lives inside the mmap.** `data_offset` is an offset *into* the
metadata mapping — mmapping it separately returns `EINVAL`. The mapping must
also be large enough to hold the ring (8 data pages here); mapping only two
pages leaves the rest outside, and `data_head` then reads 0 forever while the
kernel writes into it.

**Ring field offsets** in `perf_event_mmap_page`: `data_head` 0x400,
`data_tail` 0x408, `data_offset` 0x410, `data_size` 0x418. Reading at 0x48
(`userpg->size`) returns zeros — that field is `offsetof(__reserved)`, not a
field offset.

**Register values follow register-INDEX order**, not the order requested.
Reading them back in request order shifts every value after the first gap.

**Absent registers are not zero.** The kernel reports only what it had at the
trap. `Sample.regs` contains just those; `sample["x0"]` raises `KeyError` when
x0 was not reported, so a missing register is never confused with a real `0`.

**`adb exec-out su -c` is not binary-safe.** It inserts stray `\r` bytes,
corrupting every header field past the ELF magic. `kh/elf.py` uses `adb pull`
instead.

**vaddr != file offset.** A static Android binary can have
`LOAD off=0x187c0 vaddr=0x2197c0`, and a mapping's reported file offset is a
page-rounded prefix. `kh/elf.py` resolves addresses through the program
headers rather than arithmetic on the vaddr.

## Tests

```
python3 test_kh.py
```

Covers mask building, sample parsing (including the absent-vs-zero rule) and
ELF segment math. No device required.