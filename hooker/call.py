"""Call an arbitrary function in a running process -- the NativeFunction primitive.

    from hooker import Call

    with Call(device, pid, tid) as c:
        c.gadget_in("com.example.game")           # a park gadget inside the target
        c.call(fn_addr, [8])                       # -> 448, from `add x0,x0,#0x1b8`
        c.call(fn_addr, [2.5, 4.0], fp=True)       # -> 10.0, args in d0/d1

WHAT THIS IS. Frida's `NativeFunction`, built on the one write path this project has
device-verified: `PTRACE_SETREGSET(NT_PRSTATUS)` on a thread the tracer owns. The function
runs **for real** -- in-process, with the real heap, TLS and globals -- and its side effects
are real. The only thing redirected is where it returns to. This is not an emulator and not
a VM, and it deliberately is not Frida: a Frida agent is megabytes written into executable
memory, which is exactly what an integrity check that maps-and-byte-compares the on-disk
file will catch. A register call writes no code at all.

HOW IT WORKS, in four steps:

  1. attach, stop the thread, save NT_PRSTATUS **and** NT_PRFPREG
  2. x0..x7 = args, x30 = a branch-to-self gadget, PC = the function
  3. run it, then poll until `pc == gadget`
  4. x0 (or d0) is the result; restore both regsets and detach

THE GADGET IS NOT OPTIONAL and has no default. `x30` must point into the TARGET's address
space -- the tracer's own code is a different process -- so `gadget_in()` scans the target's
executable mappings for a `b .` and refuses rather than guessing. **Alignment is not
cosmetic:** a scan for the `b .` word with no alignment check found 6982 hits in one engine
dump of which 4 were instructions, so an unaligned "gadget" jumps into the middle of an
instruction and faults.

WHY POLLING AND NOT PTRACE_CONT. A running thread that executes no syscall generates no
event, so `CONT` + `waitpid` blocks forever -- measured, that version hung with no output.
Polling is sound here and only here, because `b .` parks permanently: however coarsely we
poll, the stop lands with `pc` exactly at the gadget. This would NOT be sound for an
arbitrary return address.

WHY FP IS SAVED. A called function may destroy d0-d31 and a float-heavy one will. A tracer
that restores only NT_PRSTATUS returns the correct answer AND silently wrecks the caller's
FP state, corrupting the target's own arithmetic -- invisible at the call site. Measured:
with the restore disabled the check reports the target's FP state DIFFERENT afterwards.

THE THREAD MATTERS. This stops the thread it is given. On a target that runs a main-thread
liveness watchdog, giving it the main thread kills the process -- measured on
com.miniclip.eightballpool, where freezing the UI thread alone for ~3.5s is fatal with no
ptrace involved. Pass the thread that does the work, not the UI thread.

WHAT IT COSTS. Thread-stop latency per call, not per instruction: the poll interval (2ms by
default) bounds how long the target is held stopped. That is cheap for reading a value and
ruinous for anything in a hot loop.
"""
import os
import re
import subprocess
import time

from .device import Device
from .so import load_base_of

# The device-side binary. Built by `make pt_call`.
REMOTE_CALL = "/data/local/tmp/pt_call"

# The instruction that parks: `b .` in AArch64.
B_ALIGNED = 0x14000000

# How long to let a call run before giving up. Generous, because a call that never returns
# is a wedged target and the caller needs its thread back, not a fast wrong answer.
CALL_TIMEOUT = 15.0


class CallError(RuntimeError):
    """The call could not be made, or the target refused it. Carries the probe's report."""


def _dynsym_addr(elf_bytes: bytes, name: str, load_base: int):
    """The runtime address of `name` in an ELF file loaded at `load_base`.

    A symbol's st_value is a VIRTUAL ADDRESS for a shared object, so the runtime address
    is load_base + st_value. It is NOT load_base + file_offset -- that mistake is worth
    0x48000 bytes on this device's libc and jumps into the middle of unrelated code.
    """
    import struct
    if len(elf_bytes) < 64 or elf_bytes[:4] != b"\x7fELF":
        return None
    e_shoff = struct.unpack_from("<Q", elf_bytes, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", elf_bytes, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", elf_bytes, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", elf_bytes, 0x3E)[0]
    if e_shoff == 0 or e_shnum == 0:
        return None

    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if off + 64 > len(elf_bytes):
            break
        sh_name, sh_type = struct.unpack_from("<II", elf_bytes, off)
        sh_addr, sh_offset, sh_size = struct.unpack_from("<QQQ", elf_bytes, off + 16)
        sh_link = struct.unpack_from("<I", elf_bytes, off + 40)[0]
        secs.append(dict(name_off=sh_name, type=sh_type, offset=sh_offset,
                          size=sh_size, link=sh_link))
    if e_shstrndx >= len(secs):
        return None
    st = secs[e_shstrndx]
    sdata = elf_bytes[st["offset"]:st["offset"] + st["size"]]

    for s in secs:
        if s["type"] != 11:      # SHT_DYNSYM
            continue
        if s["link"] >= len(secs):
            continue
        strs = secs[s["link"]]
        sdata2 = elf_bytes[strs["offset"]:strs["offset"] + strs["size"]]
        n = s["size"] // 24
        for k in range(n):
            off = s["offset"] + k * 24
            if off + 24 > len(elf_bytes):
                break
            st_name = struct.unpack_from("<I", elf_bytes, off)[0]
            st_value = struct.unpack_from("<Q", elf_bytes, off + 8)[0]
            if st_name >= len(sdata2):
                continue
            end = sdata2.find(b"\0", st_name)
            nm = sdata2[st_name:end].decode(errors="replace")
            if nm == name and st_value:
                return load_base + st_value
    return None


class Call:
    """Call functions in a target process. Use as a context manager.

    The context manager detaches on exit, including on an exception: leaving a thread
    stopped with a tracer attached is a wedged process rather than a failed call.
    """

    def __init__(self, device: Device = None, pid: int = None, tid: int = None,
                 remote: str = REMOTE_CALL, serial: str = None,
                 allow_main: bool = False):
        self.device = device or Device(serial=serial)
        self.pid = pid
        self.tid = tid
        self.remote = remote
        self.gadget = None
        self._pushed = False
        self._loaded = []      # [(page, size)] -- every page this Call put in the target
        self.allow_main = allow_main

    # ---------------------------------------------------------------- transport

    def sh(self, cmd: str, timeout: int = 60) -> str:
        return self.device.sh(cmd, timeout=timeout)

    def _push(self):
        if self._pushed:
            return
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        bin_local = os.path.join(root, "bin", os.path.basename(self.remote))
        root_local = os.path.join(root, os.path.basename(self.remote))
        local = bin_local if os.path.exists(bin_local) else root_local
        if not os.path.exists(local):
            raise CallError(
                f"{os.path.basename(self.remote)} not built. Run `make pt_call` in "
                f"{root} -- a probe that is not rebuilt runs the OLD "
                "binary, and here the answer is a single number that a stale build would "
                "keep returning.")
        subprocess.run(self.device._adb + ["push", local, self.remote],
                       check=True, capture_output=True)
        self.sh(f"chmod 755 {self.remote}")
        self._pushed = True

    # ---------------------------------------------------------------- the gadget

    def gadget_in(self, process_name: str = None, region: tuple = None,
                  limit_mb: int = 80, max_scan_mb: int = 96) -> int:
        """Find a branch-to-self inside the target and remember it. Returns the address.

        Scans the target's executable mappings for an ALIGNED `b .` and verifies the word
        by reading it back.

        BOUND IT, or it scans ~400MB and takes minutes. Two ways, and the second is the one
        that works on a packed game:

          * `process_name` -- a substring of the mapping's file name.
          * `region=(lo, hi)` -- an explicit address range. **Needed for an unpacked
            image**, which appears in /proc/pid/maps as `(deleted)` with no name at all, so
            there is nothing for process_name to match. The caller knows the base; this is
            that knowledge being used.

        Chunks at 1MB, not 4KB. Measured here: a 4KB read costs 0.22s and a 1MB read costs
        0.39s, so the round trip dominates and small chunks multiply the cost by ~250x.
        That is `Memory.read_region`'s lesson, applied.

        Refuses when nothing is found. There is no fallback address: a gadget in the wrong
        address space is a jump into unmapped memory, and this method exists so that
        failure is a named refusal rather than a crash in the target.
        """
        import struct
        if self.pid is None:
            raise CallError("no pid: construct Call with pid=<target> before scanning")

        if region is not None:
            spans = [("region", int(region[0]), int(region[1]))]
        else:
            maps = self.sh(f"grep -E 'r-x' /proc/{self.pid}/maps 2>/dev/null")
            spans = []
            for line in maps.splitlines():
                parts = line.split()
                if len(parts) < 2:
                    continue
                # Executable is RE-CHECKED here rather than trusted to the grep above. The
                # grep is an optimisation -- it keeps a 400MB maps read off the wire -- and
                # relying on it means a maps string from any other source (a fixture, a
                # capture, a different device's output) has its permissions silently
                # ignored. A gadget in a readable-but-not-executable mapping is a jump into
                # memory the kernel will refuse to run, so this is a correctness check, not
                # a repeat of the grep.
                if len(parts[1]) < 3 or parts[1][2] != "x":
                    continue
                if process_name and process_name not in parts[-1]:
                    continue
                try:
                    lo_hex, hi_hex = parts[0].split("-")
                    spans.append((parts[-1], int(lo_hex, 16), int(hi_hex, 16)))
                except ValueError:
                    continue
            if not spans:
                raise CallError(
                    f"/proc/{self.pid}/maps has no executable mapping"
                    f"{' matching ' + process_name if process_name else ''}, so there is "
                    "nothing to scan. That is a different fact from 'no gadget in it': "
                    "either the process is gone, or its executable mappings are not in "
                    "the listing at all.")

        scanned = 0
        skipped = []
        for name, lo, hi in spans:
            size = hi - lo
            if size > limit_mb * 1024 * 1024:
                skipped.append((name, size))
                continue
            if scanned >= max_scan_mb * 1024 * 1024:
                break

            # Fast-path: device-side scanning if available on transport
            if hasattr(self.device, "transport") and hasattr(self.device.transport, "scan_gadget"):
                try:
                    found = self.device.transport.scan_gadget(self.pid, B_ALIGNED, lo, hi)
                    if found:
                        self.gadget = found
                        return found
                except Exception:
                    pass

            off = lo
            CHUNK = 1 << 20
            while off < hi - 4 and scanned < max_scan_mb * 1024 * 1024:
                want = min(CHUNK, hi - off)
                chunk = self.device.read_mem(self.pid, off, want)
                if not chunk:
                    off += want
                    continue
                scanned += len(chunk)
                # Search the raw bytes, THEN check alignment. Deliberate: the failure this
                # guards against is an UNALIGNED match, so the test is applied to a
                # candidate rather than assumed by stepping 4 at a time from a base that
                # might itself be unaligned.
                pat = struct.pack("<I", B_ALIGNED)
                start = 0
                while True:
                    i = chunk.find(pat, start)
                    if i < 0:
                        break
                    start = i + 1
                    addr = off + i
                    if addr % 4:
                        continue
                    self.gadget = addr
                    return addr
                off += len(chunk)

        raise CallError(
            f"no aligned `b .` gadget found in {self.pid}"
            f"{' region' if region else ''}"
            f"{' mapping ' + process_name if process_name else ''} after scanning "
            f"{scanned / 1024 / 1024:.1f} MB."
            + (f" Skipped {len(skipped)} mapping(s) over the {limit_mb}MB size limit: "
               + ", ".join(f"{n.split('/')[-1]} ({s // 1024 // 1024}MB)" for n, s in skipped[:4])
               if skipped else "")
            + " Pass region=(lo, hi) for an unpacked image -- it shows in maps as "
              "(deleted) with no name to match on.")

    # ---------------------------------------------------------------- the call

    def load_so(self, local_path: str, symbols=("libc.so",), base_hint: int = None,
                run_init: bool = True, allow_main: bool = None):
        """Load a compiled aarch64 shared object into the target and return its symbols.

        `local_path` is a .so on the HOST. It is pushed, parsed, relocated, and written
        into a page the target owns. The return value is {name: runtime_address}, so:

            addrs = c.load_so("/tmp/payload.so")
            c.call(addrs["add3"], [1, 2, 3])     # -> 6

        This is the piece that turns "we can run raw machine code" into "we can run a
        program". A .so is not a flat blob: its segments have distinct virtual addresses,
        and its imports need their addresses written into the GOT before any of them can
        be called. `hooker/so.py` does that arithmetic and is tested offline (tests/
        test_so.py, including a mutation test proving the relocations are load-bearing).

        `symbols` names the libraries whose symbols the .so imports are resolved against
        -- the target's own libc, normally. Resolution is by the DYNSYM of the library as
        it is mapped IN THE TARGET, because a symbol's runtime address depends on where
        that library was loaded, which changes per launch.

        `base_hint` skips the mapping: pass the address the image was actually placed at
        and it is used as-is. It exists for the case where the caller has already made a
        page and does not want a second one.

        RAISES rather than returning a partial load. A .so with an unresolved import is
        loaded-but-broken, and it fails at the first call rather than at load time, which
        reads as a bug in the payload.
        """
        from .so import SoFile, SoError

        so = SoFile(local_path)
        self._push()

        # 1. a page for the image. RWX, because the loader writes code and the CPU then
        #    executes it. This is the one step with an unresolved reliability question --
        #    it succeeded on some attempts and failed on others in the same session, so
        #    it is retried and a failure is reported rather than passed off as a load
        #    error.
        page = self._map_rwx(so.span)
        if page is None:
            raise CallError(
                f"could not map an executable page of {so.span:#x} bytes in the target. "
                "This is the one step that has been observed to fail intermittently, so "
                "it is reported rather than retried silently.")

        # 2. the image's bytes, and the relocations, at that page.
        #    The page is ALREADY allocated at this point, so a failure here must unmap it:
        #    a refused load that leaves a page behind is a leak the caller cannot see,
        #    and a load that is refused half the time (as the first device run was, on a
        #    grep pattern that matched nothing) would leak a page per attempt.
        try:
            patches = so.relocate(page, self._resolve_symbol(symbols))
        except SoError as e:
            self._unmap(page, so.span)
            raise CallError(f"relocating {local_path}: {e}") from None

        # layout() and patches() are keyed by ABSOLUTE address; write each chunk where it
        # belongs. The image may be larger than one page, so this is several writes.
        for addr, data in so.layout(page).items():
            self.device.write_mem(self.pid, addr, data)
        for addr, data in patches.items():
            self.device.write_mem(self.pid, addr, data)

        # 3. execute constructors (.init_array and DT_INIT)
        #
        # The page is registered with _loaded BEFORE the constructors run. Ordering is
        # load-bearing: a constructor that raises would otherwise leave an RWX page in
        # the target that free() cannot see, because _loaded is what free() walks.
        # Registering early means a failed load is still reclaimable by the caller.
        self._loaded.append((page, so.span))
        if run_init:
            for fn in so.init_array(page, patches):
                self.call(fn, allow_main=allow_main)

        # 4. the symbols, at page + their vaddr.
        return {name: page + vaddr for name, vaddr in so.symbols.items() if vaddr}

    def _unmap(self, page: int, size: int) -> bool:
        """munmap one range in the target. True if it was released.

        munmap is called in the target, on the target's own libc, for the same reason
        everything else here is done there: writing /proc/pid/mem cannot unmap, only
        overwrite.
        """
        MUNMAP_OFF = 0xE7100
        munmap_fn = self._libc_symbol("munmap") if hasattr(self, "_libc_symbol") else None
        if munmap_fn is None:
            libc = self._libc_base()
            if libc is None:
                return False
            munmap_fn = libc + MUNMAP_OFF
        try:
            r = self.call(munmap_fn, [page, size])
        except CallError:
            return False
        # munmap returns 0 on success. It returns 0 for a range that WAS NOT MAPPED too,
        # so the return value alone cannot be trusted -- the maps are checked.
        if r != 0:
            return False
        return not self._is_mapped(page)

    def _is_mapped(self, addr: int) -> bool:
        """Is `addr` still inside a mapping of the target?"""
        for line in self.sh(f"cat /proc/{self.pid}/maps 2>/dev/null").splitlines():
            p = line.split()
            if len(p) < 1 or "-" not in p[0]:
                continue
            try:
                lo, hi = (int(x, 16) for x in p[0].split("-"))
            except ValueError:
                continue
            if lo <= addr < hi:
                return True
        return False

    def free(self) -> int:
        """Unmap every page this Call created in the target. Returns how many.

        Every load leaks a page into the target and nothing else would reclaim it: the
        pages are anonymous mappings, not the game's heap, so the game's allocator never
        touches them. A search loop that loads per iteration would put thousands of pages
        into the game.

        Verified by checking /proc/<pid>/maps, not by trusting munmap's return value:
        munmap returns 0 for a range that was not mapped as well as for one it released.
        """
        freed = 0
        for page, size in list(self._loaded):
            if self._unmap(page, size):
                freed += 1
            self._loaded.remove((page, size))
        return freed

    @property
    def leaked_pages(self) -> int:
        """How many pages this Call has put in the target and not reclaimed."""
        return len(self._loaded)

    def _resolve_symbol(self, libraries):
        """Build a resolver for imported symbols, against the TARGET's own libraries.

        The addresses come from the library as mapped in the target, because a symbol's
        runtime address depends on where the library loaded, and that changes per launch.
        """
        cache = {}

        def resolve(name):
            if not name:
                return None
            if name in cache:
                return cache[name]
            for lib in libraries:
                key = (lib, name)
                if key in cache:
                    addr = cache[key]
                    if addr is not None:
                        return addr
                    continue
                addr = self._symbol_in(lib, name)
                cache[key] = addr
                if addr is not None:
                    cache[name] = addr
                    return addr
            cache[name] = None
            return None

        return resolve

    def _symbol_in(self, library, name):
        """The runtime address of `name` in `library`, as mapped in the target.

        Read from the target's own libc: the DYNSYM's st_value is a vaddr, and the
        runtime address is (library load base + st_value). The load base is the mapping
        start MINUS the mapping's file offset -- using the mapping start instead is the
        0x48000 error that once jumped a live call into the middle of unrelated code.
        """
        import struct
        # The pattern is the library name WITHOUT a leading space. A maps line is
        # "<range> <perms> <offset> <dev> <inode> <path>", and the path here is
        # "/apex/com.android.runtime/lib64/bionic/libc.so" -- a SLASH precedes "libc.so",
        # not a space. So `grep ' libc.so'` matches nothing, and the resolver then reports
        # every import as unresolved and the load is refused. Measured: the refusal was
        # correct and the diagnosis was not.
        maps = self.sh(f"grep '{library}' /proc/{self.pid}/maps 2>/dev/null")
        if not maps.strip():
            return None
        load = None
        for line in maps.splitlines():
            lb = load_base_of(line)
            if lb is not None:
                load = lb
                break
        if load is None:
            return None
        path = None
        for line in maps.splitlines():
            p = line.split()
            if len(p) >= 6 and p[-1].endswith("/" + library):
                path = p[-1]
                break
        if not path:
            return None
        # Pull the file and read its dynsym. The file on disk is the same one the target
        # mapped, so its st_value is the right vaddr.
        remote = "/data/local/tmp/.so_syms.so"
        self.sh(f"cp {path} {remote} 2>/dev/null; chmod 644 {remote}")
        import subprocess
        local = "/tmp/.so_syms.so"
        subprocess.run(self.device._adb + ["pull", remote, local], capture_output=True)
        try:
            with open(local, "rb") as f:
                data = f.read()
        except OSError:
            return None
        return _dynsym_addr(data, name, load)

    def _libc_symbol(self, name: str) -> int | None:
        """Resolve a libc symbol dynamically; falls back to known offsets on failure."""
        if not hasattr(self, "_libc_sym_cache"):
            self._libc_sym_cache = {}
        if name in self._libc_sym_cache:
            return self._libc_sym_cache[name]
        try:
            addr = self._symbol_in("libc.so", name)
            if addr is not None:
                self._libc_sym_cache[name] = addr
                return addr
        except Exception:
            pass
        libc = self._libc_base()
        if libc is not None:
            fallbacks = {"mmap": 0xE7720, "munmap": 0xE7100}
            if name in fallbacks:
                return libc + fallbacks[name]
        return None

    def _map_rwx(self, size):
        """An executable page in the target, or None.

        Retries, because this has been observed to fail intermittently for reasons that
        are not yet characterised. It is the one step of the loader whose reliability is
        unknown, and pretending otherwise would put a mystery failure into the middle of
        an otherwise deterministic sequence.
        """
        MMAP_OFF = 0xE7720
        mmap_fn = self._libc_symbol("mmap") if hasattr(self, "_libc_symbol") else None
        if mmap_fn is None:
            libc = self._libc_base()
            if libc is None:
                return None
            mmap_fn = libc + MMAP_OFF
        for _ in range(6):
            r = self.call(mmap_fn, [0, size, 7, 0x22, 0xFFFFFFFFFFFFFFFF, 0])
            if r < (1 << 63) and r > 0x1000:
                return r
        return None

    def _libc_base(self):
        maps = self.sh(f"grep 'bionic/libc.so' /proc/{self.pid}/maps 2>/dev/null")
        for line in maps.splitlines():
            p = line.split()
            if len(p) >= 6 and "x" in p[1]:
                lb = load_base_of(line)
                if lb is not None:
                    return lb
        return None

    def call(self, func: int, args=(), fp: bool = False, timeout: float = CALL_TIMEOUT,
             return_float: bool = False, allow_main: bool = None,
             func_name: str = None, swap_fetch: int = None, swap_blk: int = None,
             peek_at: int = None, swap_fetch2: int = None, swap_fetch3: int = None,
             ticks: int = None, shot_blk: int = None, clones_blk: int = None,
             snap_out: str = None) -> int | float:
        """Call `func` with `args` and return what it puts in x0 (or d0).

        `swap_fetch`/`swap_blk` make the call index `swap_blk` instead of the engine's own
        ball array: a hardware breakpoint on `swap_fetch - 4` (the base load) sets x8 and
        skips that one instruction. Nothing in game memory changes. Both are required
        together, and neither is honoured on the daemon fast path -- see below.

        `peek_at` arms a breakpoint that only READS x8 and reports it as "PEEK  array=...".
        That is how the real array is discovered without firing a shot.

        `args` is at most 8 values. With `fp=True` the first two are passed as doubles in
        d0/d1, which is where AAPCS puts a float argument -- an x-register would deliver
        the bit pattern as an integer and the callee would read garbage.

        Raises CallError on any failure. It never returns a plausible default: a call that
        did not land has no result, and 0 is a result.
        """
        if self.pid is None:
            raise CallError("no pid")
        # Refuse fork HERE as well as in pt_call, so the daemon fast path cannot skip
        # it. A forked child of this process cannot run libc code AND this tracer does
        # not adopt children -- measured twice, two dead games.
        if func_name in ("fork", "vfork", "clone", "fork64"):
            raise CallError(
                "%s is not a callable function here: the child cannot run libc code "
                "(ART resets SIGSEGV to SIG_DFL in it) and no tracer in this project "
                "sets PTRACE_O_TRACEFORK, so the child's stop would wedge the traced "
                "thread. Use Call.call(step, ...) instead." % func_name)
        if self.gadget is None:
            raise CallError("no gadget: call gadget_in() first. x30 must point into the "
                            "target, and there is no safe default.")
        if len(args) > 8:
            raise CallError(f"{len(args)} arguments: only x0..x7 can carry a value, so at "
                            "most 8 are supported")
        # The redirect is ONE mechanism with two numbers. Half of it is not a weaker
        # redirect, it is a call that steps the REAL array while the caller believes it did
        # not -- so both-or-neither is enforced here, and CallError rather than a warning.
        if (swap_fetch is None) != (swap_blk is None):
            raise CallError("swap_fetch and swap_blk must be given together: a fetch with no "
                            "block would arm a breakpoint that rewrites x8 to nothing, and a "
                            "block with no fetch would never arm at all")
        if swap_fetch is not None:
            if swap_fetch < 0x1008:
                raise CallError(f"swap_fetch {swap_fetch:#x} is not a code address (the arm "
                                "target is fetch-4; a bad one parks the thread)")
            if swap_blk < 0x1000:
                raise CallError(f"swap_blk {swap_blk:#x} is not an address; a null base "
                                "faults the engine's indexed load")
        if swap_fetch is not None and peek_at is not None:
            raise CallError("swap_fetch and peek_at both target the base register: the peek "
                            "would report the block the swap just installed")

        target_tid = self.tid or self.pid
        is_main = (int(target_tid) == int(self.pid))
        permit_main = self.allow_main if allow_main is None else allow_main

        if is_main and not permit_main:
            raise CallError(
                f"Refusing to execute on main thread (tid={target_tid} == pid={self.pid}). "
                "Freezing the Android main/UI thread for >3.5s triggers an unrecoverable ANR watchdog crash. "
                "Specify a worker thread (e.g. c.tid = worker_tid), or pass allow_main=True to override."
            )

        if is_main and permit_main and timeout == CALL_TIMEOUT:
            # Clamp default 15s timeout to 3.0s to remain strictly under the 3.5s watchdog ceiling
            timeout = 3.0

        # Fast-path: the daemon can ptrace the target in-process (0.03 s measured,
        # against ~0.3 s for a pushed pt_call). BaseTransport.call_func raises
        # NotImplementedError when a transport has no such path; ANY other failure is
        # remembered rather than discarded, because the pt_call fallback below fails
        # for its own reasons and the report should name both.
        fast_err = None
        fast_ok = False
        # A device object with no transport is the "no fast path here" case, not a
        # failure: the fixture devices in tests have none, and neither does a caller who
        # only ever wanted the pushed probe. Resolve that BEFORE the try, so a missing
        # attribute cannot be reported as a wedged-thread risk.
        _transport = getattr(self.device, "transport", None)
        try:
            if _transport is None:
                raise NotImplementedError("no transport on this device")
            if swap_fetch is not None or peek_at is not None:
                # The daemon's execute path has no way to carry a breakpoint, and silently
                # running the call WITHOUT the redirect would step the real array while
                # reporting a clone result. Skip it rather than degrade it.
                raise NotImplementedError("a breakpoint needs the pushed probe")
            x0, d0 = _transport.call_func(
                self.pid, self.tid or self.pid, func, self.gadget,
                args=tuple(args), fp=fp, timeout=timeout
            )
            fast_ok = True
        except NotImplementedError:
            pass
        except Exception as e:
            fast_err = e

        # DO NOT FALL BACK ONTO A THREAD THE FAST PATH MAY HAVE LEFT TRACED.
        #
        # The daemon runs pt_call itself, through popen(), and a popen'd process cannot
        # be reclaimed safely when the socket times out: the daemon answers the client
        # and the pt_call it started may still own the trace. The fallback below then
        # SEIZEs the same tid, gets ESRCH ("No such process" -- which is what a ptrace
        # error for an already-traced thread looks like here), and RETRIES nothing; the
        # thread is left stopped and the app dies. Three games went that way before the
        # shape was clear.
        #
        # A failed fast path is therefore reported, not papered over: the caller re-runs
        # once the transport is healthy, and the physics thread is never double-traced.
        if fast_err is not None:
            raise CallError(
                "the daemon's execute path failed, and falling back to a second tracer "
                "on the same thread is how a stopped physics thread gets wedged: "
                f"{fast_err!r}. Re-run with transport_mode='adb' to skip the daemon.")
        if fast_ok:
            if return_float or fp:
                return d0
            return x0

        self._push()

        argv = [f"{self.remote}", str(self.tid or self.pid), "--gadget", hex(self.gadget),
                "--func", hex(func), "--timeout", str(timeout)]
        if args:
            argv += ["--args", ",".join(str(a) for a in args)]
        if fp:
            argv += ["--fp"]
        if func_name:
            # The device-side probe refuses fork/vfork/clone BY NAME; without the name it
            # has no way to tell (the address is per-launch). Cheap, and it is the only
            # thing standing between a caller and a wedged physics thread.
            argv += ["--func-name", str(func_name)]
        if swap_fetch is not None:
            # --swap-at is the base LOAD (fetch-4). Deriving it here rather than in the
            # probe keeps one definition of "the instruction before the fetch", and the
            # probe skips exactly 4 bytes from it, which is that same instruction.
            argv += ["--swap-at", hex(swap_fetch - 4), "--swap-blk", hex(swap_blk)]
            if swap_fetch2 is not None:
                argv += ["--swap-at2", hex(swap_fetch2 - 4)]
            if swap_fetch3 is not None:
                argv += ["--swap-at3", hex(swap_fetch3 - 4)]
        if peek_at is not None:
            argv += ["--peek-at", hex(peek_at)]
        if ticks is not None and ticks > 1:
            argv += ["--ticks", str(ticks)]
        if shot_blk is not None:
            argv += ["--shot-blk", hex(shot_blk)]
        if clones_blk is not None:
            argv += ["--clones-blk", hex(clones_blk)]
        if snap_out is not None:
            argv += ["--snap-out", str(snap_out)]

        # One root shell, per devenv.sh's lesson: `su -c` over adb cannot authenticate
        # without the key on stdin, and splitting this across adb calls loses the race.
        out = self.sh(" ".join(argv), timeout=int(timeout) + 20)
        # The '0x' PREFIX IS OPTIONAL. The probe prints x0 with "%#PRIx64", and C's
        # alternate-form flag omits the prefix for ZERO -- so a function that returns 0
        # prints "RETURN  x0=0", not "0x0". A pattern that requires the prefix therefore
        # fails on every zero return, and the failure reads as "the call did not land"
        # rather than as "the answer was 0". Measured: munmap returns 0 on success, and
        # that success was reported as a broken call.
        m = re.search(r"RETURN  x0=(0x[0-9a-f]+|0)\b", out)
        if not m:
            raise CallError(
                "the call did not report a return value. The probe's own output follows, "
                "and it names the stage that failed:\n" + out.strip()[-1200:]
                + (f"\n\n(the daemon fast path had already failed too: {fast_err!r})"
                   if fast_err is not None else ""))
        if peek_at is not None:
            # Same reasoning as the swap: a completed call says nothing about whether the
            # watched instruction ran. No PEEK line means the loop never reached the fetch,
            # which is an answer of "no array", not an array of zero.
            mp = re.search(r"PEEK  array=(0x[0-9a-f]+)", out)
            if not mp:
                raise CallError(
                    "the call returned but the peek at %#x never fired, so the ball loop did "
                    "not reach the fetch. Probe output:\n%s"
                    % (peek_at, out.strip()[-1200:]))
            return int(mp.group(1), 16)
        if swap_fetch is not None:
            # A completed call proves NOTHING about the redirect. The probe reports the swap
            # count precisely because zero is indistinguishable from success here: the
            # engine would have answered correctly, on the wrong array.
            ms = re.search(r"redirect: (\d+) swap", out)
            if not ms or int(ms.group(1)) == 0:
                raise CallError(
                    "the call returned but the array redirect never fired (%s). The engine "
                    "stepped its OWN array, so any motion read afterwards is the real shot, "
                    "not the simulation. Probe output:\n%s"
                    % (ms.group(0) if ms else "no redirect line", out.strip()[-1200:]))
        if return_float or fp:
            mf = re.search(r"RETURN  d0=([0-9.eE+-]+)", out)
            if not mf:
                raise CallError("asked for a float result but the probe reported no d0:\n"
                                + out.strip()[-1200:])
            return float(mf.group(1))
        return int(m.group(1), 16)

    # ---------------------------------------------------------------- lifetime

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        # Free any pages allocated or loaded into the target during this session
        if hasattr(self, "_loaded") and self._loaded:
            try:
                self.free()
            except Exception:
                pass
        return False
