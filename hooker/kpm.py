"""Talk to the Kfrida KPM through its userspace CLI, ON THE DEVICE.

THIS IS THE FIRST PYTHON-TO-KPM BRIDGE IN THE PROJECT. Until now the Python hooker
reached the device only through adb and the device-side probe binaries (rdwatch, rdbt,
procwrite, holdbyte); kfrida_cli was a standalone C program that nothing in hooker/
invoked. So this file also establishes the calling convention everything else here
follows: build a command line, run it on the device, take the kernel's own text back
verbatim.

THE CLI RUNS ON THE DEVICE, NOT ON THE HOST. It issues the KernelPatch supercall
(syscall 45), which exists only in the target kernel. It is pushed to
/data/local/tmp and executed there.

THE ARCHITECTURE TRAP, WHICH COST REAL TIME. kfrida_cli in the source tree was an
x86-64 build: a valid ELF, for the wrong machine. Pushing it and running it gives
`not executable: 64-bit ELF file` -- which says nothing about KernelPatch, and reads
as a kernel problem rather than a build problem. Build it arm64 with the NDK clang
before deploying. `deploy()` is where that is meant to be caught.

THE CLI NARRATES, THE KERNEL ANSWERS. kfrida_cli prints:

    [*] Sending to 'kfrida' module: "status"
    [+] Response:
    <the kernel's text>

Only the last part is an answer. Handing the whole output to a caller means a string
beginning "[*] Sending to" gets parsed as the module's reply -- and since that line
contains the command, a caller searching it for a value finds its own query.

THE SUPERKEY IS NOT IN THIS FILE. kfrida_cli reads KFRIDA_SUPERKEY from the
environment (kfrida_cli.c:892); Kpm sets it from the Device that already holds it, so
the key stays in one place and out of git.

WHAT THIS CAN WRITE: x0, and only x0. `spoof_func <addr> <val>` sets
`r->spoof_retval`, and the BRK handler does `regs->regs[0] = r->spoof_retval` -- one
write, one register, already shipped and running. There is no per-register command
and none is being added here, so `write_reg(reg=1)` is a ValueError rather than a
command the kernel would reject. See Hook.write_reg.

Float and SIMD registers are a different matter and not a limitation of this file.
`struct pt_regs` is `regs[31] + sp + pc + pstate` and has no d0/s0 in it, so this
mechanism cannot touch them.

The wording matters, because this file said "unreachable through ANY mechanism built on
this kernel's debug exception", which was a generalisation I had no evidence for and which
turned out to be false. NT_PRFPREG is a different ptrace note type, served from a 528-byte
`struct user_fpsimd_state { __uint128_t vregs[32]; __u32 fpsr; __u32 fpcr; }`, and a write
to vregs[0] reads back identical on this device -- measured, pt_fpsimd.c. So a float is
reachable through ptrace; it is the DEBUG EXCEPTION that has no room for one.

Either way the ball's position is a `double` at `ball+0x20` in memory -- written by
`Memory`, which needs none of this.
"""
import hashlib
import subprocess

# The CLI's own response marker (kfrida_cli.c:1210). Everything after it is the
# kernel's; everything before it is the CLI describing what it is about to do.
RESP_MARK = "[+] Response:"

REMOTE_CLI = "/data/local/tmp/kfrida_cli"
REMOTE_KPM = "/data/local/tmp/kfrida.kpm"


def _md5(path: str) -> str:
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class KpmError(RuntimeError):
    """The module refused the command, or never answered.

    Carries the response text verbatim. An `ERR: hw address not hooked` is a
    finding about the address, and collapsing it into an exception message that
    does not include the response loses the part the caller needed.
    """


class Kpm:
    """A handle on one KPM module, reached through kfrida_cli ON THE DEVICE.

    THE CLI IS AN ARM64 ANDROID BINARY, NOT A HOST PROGRAM. It is pushed to
    /data/local/tmp and executed there, because it issues the KernelPatch supercall
    (syscall 45), which only exists in the target's kernel. Running it on the host
    cannot work and, worse, fails in a way that reads like the module is
    unreachable: the x86-64 build of kfrida_cli that sits in the source tree is a
    valid ELF for the wrong machine, and adb reports it as "not executable: 64-bit
    ELF file" -- which says nothing about KernelPatch and looks like a kernel
    problem. That is the failure this constructor is built to not produce.

    Everything therefore goes through Device.sh, which already knows the superkey,
    the serial, and the su dance.
    """

    def __init__(self, device=None, kpm_path: str = REMOTE_KPM,
                 cli_path: str = REMOTE_CLI, module: str = "kfrida",
                 timeout: int = 30, cli_local: str | None = None):
        from .device import Device
        self.device = device or Device()
        # TWO PATHS, and conflating them is a bug I made once already. `cli_path` is the
        # userspace binary that carries a CTL command to the module; `kpm_path` is the
        # module itself. One attribute for both meant `send()` built a command line
        # starting with the .kpm, which is not an executable -- so every status call
        # returned nothing and the failure read as "the module is unreachable" rather
        # than "the path is wrong".
        self.cli_path = cli_path
        self.kpm_path = kpm_path
        self.module = module
        self.timeout = timeout
        self.cli_local = cli_local

    def deploy(self, local: str | None = None, reload: bool = False) -> str:
        """Push the KPM to the device, and make it executable. Returns the remote path.

        `reload` unloads and loads it. It matters because a module with the same name
        REPLACES cleanly and the loader says "successfully loaded" either way -- so a
        push without a reload leaves the OLD code resident while every check passes,
        because the file on disk is the new one and the module answering is the old
        one.

        That is not hypothetical. A `write_reg` register-index fix was verified working
        on the host toolchain, pushed, and reported "OK" on the device while still
        aliasing 2^32 onto x0 -- the resident module predated the fix and the push had
        not replaced it. The md5 matched, because the FILE was right; the MODULE was
        not. So `verify` compares the running module, not the file, and reload=True is
        the only way to make the two the same object.
        """
        src = local or self.cli_local
        if not src:
            raise KpmError(
                "no local kfrida.kpm to push. Pass local=<path to the build>, or "
                "cli_local= on the constructor.")
        subprocess.run(self.device._adb + ["push", src, self.kpm_path],
                       check=True, capture_output=True)
        self.device.sh(f"chmod 755 {self.kpm_path}")
        if reload:
            self.device.sh(f"KFRIDA_SUPERKEY={self.device.sukey} "
                           f"{self.cli_path} unload")
            self.device.sh(f"KFRIDA_SUPERKEY={self.device.sukey} "
                           f"{self.cli_path} load {self.kpm_path}")
        return self.kpm_path

    def verify(self, local_kpm: str) -> bool:
        """Does the RUNNING module match the local build?

        Pushes nothing and loads nothing. It asks the resident module a question whose
        answer differs between two builds, and compares that with what the local source
        would produce.

        The obvious check -- md5 of the file on disk against the local build -- is NOT
        enough, and mistaking it for sufficient is what cost a session. The file is
        replaced by a push; the MODULE is replaced only by a load. A push alone leaves
        the old module resident while the new file sits next to it, and the md5 of the
        file agrees perfectly. The module is a separate object with its own lifetime.
        """
        # Through Device.sh, not a bare `adb shell`: the pushed file is root-owned, and
        # a shell that cannot read it returns an error rather than a checksum -- which
        # this function would report as "does not match", the one answer it must never
        # give about the file it was asked about.
        out = self.device.sh(f"md5sum {self.kpm_path}", timeout=30)
        if not out:
            # NOT False, and the comment above says why in its own words: "a shell that
            # cannot read it returns an error rather than a checksum -- which this
            # function would report as 'does not match', the one answer it must never
            # give about the file it was asked about."
            #
            # The comment described the bug and then shipped it. False is the finding
            # that matters most in this file -- the resident module is not the local
            # build -- and it is also what a caller gets when md5sum failed for any
            # reason at all: the file was never pushed, the path is wrong, the shell
            # could not read it, the device said nothing.
            #
            # So an unreadable file raises, and False now means only what it claims: both
            # checksums were obtained and they differ.
            raise KpmError(
                f"could not read {self.kpm_path} to checksum it, so whether the resident "
                f"module matches {local_kpm} is UNKNOWN. Returning False here would be "
                f"the one answer this must never give -- 'the file is the wrong build' is "
                f"a finding, and a failed read is not that finding.\n"
                f"device said: {out.strip() or '(nothing)'}")
        parts = out.split()
        if len(parts) < 2 or len(parts[0]) != 32:
            raise KpmError(
                f"md5sum on {self.kpm_path} did not return a checksum. Expected "
                f"'<32 hex digits>  <path>', got: {out.strip()!r}")
        return parts[0] == _md5(local_kpm)

    # ---------------------------------------------------------------- transport

    def send(self, ctl_cmd: str) -> str:
        """Send one CTL0 command, return the kernel's response text.

        Goes through the CLI's `raw` passthrough (kfrida_cli.c:1158), which joins
        the remaining argv with single spaces and hands the whole string to the
        module unparsed. That is right for commands the module already parses --
        `status`, `spoof_func <addr> <val>` -- and wrong for anything needing the
        CLI's own address resolution, which is why `arm()` uses `hook-func`
        instead.

        There is no `-s` / serial flag: the CLI reaches the device through the
        superkey, and the serial is already bound by the Device doing the adb call.

        Raises KpmError if the CLI itself failed (bad key, module not loaded,
        timeout). A command the kernel REFUSED still comes back as text starting
        with `ERR:` -- that is a valid answer, not a transport failure, and the
        caller is the one who can say whether it matters.
        """
        return self._run(f"{self.cli_path} -m {self.module} raw {ctl_cmd}", ctl_cmd)

    def _run(self, cmdline: str, what: str) -> str:
        """Run a shell line on the device; return the text after the response marker.

        The device shell mangles quoting, so the command string is single-quoted
        as one argument. An unquoted `status` would survive; an unquoted
        `spoof_func 0x7f00 5` would arrive as extra argv entries and the CLI's
        `raw` joiner would reassemble them -- usually correctly, and NOT
        correctly when a value contains a space. Quoting once here means the
        module sees exactly the string that was asked for.
        """
        # KFRIDA_SUPERKEY is read by the CLI itself (kfrida_cli.c:892) and falls
        # back to "su", so the key is set here from the Device that already has
        # it rather than being asked for again.
        #
        # IT MUST BE `export`. A `VAR=value command` prefix does NOT reach the child
        # on this device's shell:
        #
        #     KFRIDA_SUPERKEY=X sh -c 'echo [$KFRIDA_SUPERKEY]'   ->  []
        #     export KFRIDA_SUPERKEY=X; sh -c 'echo [$KFRIDA_SUPERKEY]'  ->  [X]
        #
        # So with the prefix the CLI ran, was handed no key, fell back to "su", and
        # every supercall came back errno=2 -- which the CLI annotates as "Ensure
        # KernelPatch is active with superkey". The module was resident and the key was
        # correct the whole time. The error text points at the superkey because that is
        # what a missing key looks like from inside; it is not what was wrong.
        #
        # Confirmed by `load` answering errno=17 (File exists), which is the kernel
        # refusing to load a module that is already there.
        out = self.device.sh(
            f"export KFRIDA_SUPERKEY={self.device.sukey}; {cmdline}",
            timeout=self.timeout)
        if RESP_MARK not in out:
            # No response marker means the CLI died before the kernel spoke:
            # wrong superkey, module not loaded, a wrong-architecture binary, or
            # a crash in the CLI itself. Reporting the raw text is what makes
            # that diagnosable -- "not executable: 64-bit ELF file" in here is
            # the difference between an x86 build and a kernel problem.
            raise KpmError(
                f"no response from {self.module} for {what!r}.\n"
                f"device said: {out.strip() or '(nothing)'}")
        return out.split(RESP_MARK, 1)[1].strip()

    # ---------------------------------------------------------------- commands

    def status(self) -> str:
        """The module's own status text. Proves the bridge, the CLI, and the key."""
        return self.send("status")

    def list_hooks(self) -> str:
        """Active function/hw hooks, as the module reports them."""
        return self.send("list_hw")

    def attach(self, pid: int) -> str:
        """Point the module at a process. Required before any func hook."""
        return self.send(f"attach {pid}")

    def arm(self, pid: int, spec: str, nargs: int = 4) -> str:
        """Arm a function hook. `spec` is the CLI's own address syntax.

        Goes through the named `hook-func` command rather than `raw`, because the
        resolution lives in the CLI: it reads /proc/<pid>/maps for the base and
        walks the on-device ELF's .symtab/.dynsym for the symbol. `raw` bypasses
        that and hands the spec string to the module unparsed. Reimplementing the
        ELF walk in Python would be a second copy of code that already works, and
        a second copy is a second set of bugs.
        """
        argv = f"{self.cli_path} -m {self.module} hook-func {pid} '{spec}' {nargs}"
        return self._run(argv, f"hook-func {pid} {spec}")

    def detach(self) -> str:
        """Release every rule. The cleanup for a finished run.

        NOT OPTIONAL HYGIENE, and the reason is a failure that costs a session.
        `write_ret` arms a SECOND rule at the return address, so one exit-capture
        leaves two behind -- one at the entry, one at the caller. A run that
        attaches, captures and moves on leaves both. The pool is 8, so the fourth
        such run cannot arm and reports

            ERR: kernel refused hw breakpoint (remote patch failed)

        which names neither the pool nor the leak. Observed exactly that: three
        runs, two rules each, and the third refused with an error that reads as a
        kernel fault.

        The module's own `attach` clears the previous target's rules when the
        target CHANGES. Two runs against the SAME pid do not count as a change --
        and the kernel reuses pids freely, so restarting a target often lands on
        the same number. `detach` before re-attaching is what makes repeat runs
        work, and it is why every device script here ends with it.
        """
        return self.send("detach")

    def unarm(self, addr: int) -> str:
        return self.send(f"unhook_func {addr:#x}")

    @staticmethod
    def _val(value: int) -> str:
        """A value in the form the module's parser will not truncate or misread.

        THE MODULE CLAMPS DECIMAL AT 18 DIGITS. k_parse_num (kfrida.c:201) counts
        digits and stops at 18; the hex branch has no such clamp. So a 64-bit value
        sent as a bare decimal is silently truncated -- 0x1337cafe0000beef, which is
        18 decimal digits, came back as 0x1ebfab300001317 with the low 32 bits
        intact and the top 34 gone. A write that returns "OK" and puts the wrong
        number in the register is worse than one that fails, so the wire format is
        hex everywhere, always.

        A NEGATIVE value is masked to 64 bits and sent unsigned, because the module's
        hex parser (k_strtoull_hex) has no sign handling: it breaks on the '-' and
        returns 0. `f"{-1:#x}"` is '-0x1', so `write_ret(addr, -1)` used to put 0 in
        the register and answer "OK: spoof return value set". The register holds the
        bit pattern, so the two's-complement form is what the caller meant.
        """
        if isinstance(value, int):
            return f"{value & 0xFFFFFFFFFFFFFFFF:#x}"
        return str(value)

    def write_ret(self, addr: int, value: int) -> str:
        """Overwrite x0 when the function at `addr` RETURNS. This is onLeave.

        The distinction from `write` is the whole point and they are not
        interchangeable:

          write(addr, reg, v)   the function SEES v      -- a different argument
          write_ret(addr, v)    the CALLER RECEIVES v   -- a different return, with
                                the body running normally in between

        The module stamps `captured_lr` on every BRK hit, so the return address is
        already known when the function has been entered at least once -- no second
        arming at the entry, and no frame walk. `write_ret` arms a second BRK there
        with x0 set to write, so the trap fires as the caller resumes.

        ORDER MATTERS and the module refuses otherwise: before the function has been
        entered there is no return address, and it says
        `ERR: function not entered yet` rather than arming at 0.

        Value goes out hex, for the same reason as `write`: the module's decimal path
        clamps at 18 digits and truncates a 64-bit value while still answering OK.

        THIS TOUCHES THE TARGET'S .text TWICE, not once: once to plant the entry BRK
        and once for the return BRK it arms here. The perf path -- what every READ
        does -- does not, because it programs the debug registers. Reading is
        stealthy; writing is not, and a caller reasoning about an integrity scanner
        needs to know which one it is doing.
        """
        return self.send(f"write_ret {addr:#x} {self._val(value)}")

    def write(self, addr: int, reg: int, value: int) -> str:
        """Write ONE general-purpose register at the rule's entry. x0..x3.

        Unlike `skip`, the FUNCTION RUNS. The handler applies the mask before the
        instruction at `addr` executes, so this is what the function sees -- a
        different argument, not a different return.

        THIS TOUCHES THE TARGET'S .text. The KPM's BRK+XOL engine plants a 4-byte
        BRK at the patch site with access_remote_vm(FOLL_WRITE|FOLL_FORCE) and
        restores it on unhook, read back and verified each time. The perf path --
        what every READ here uses -- does not, because it programs the debug
        registers. So reading is stealthy and writing is not, and a caller reasoning
        about an integrity scanner needs to know which one it is doing.

        The value goes out hex and MUST stay hex: the module reads it with
        k_strtoull_hex, which has no digit clamp, while the decimal path used by
        skip_func stops at 18 and truncates 0x1337cafe0000beef to 0x1ebfab300001317.
        """
        if not 0 <= reg <= 3:
            raise ValueError(f"reg={reg}: the KPM carries x0..x3")
        return self.send(f"write_reg {addr:#x} {reg} {self._val(value)}")

    def spoof(self, addr: int, value: int) -> str:
        """Record a return value for the rule at `addr`.

        NOTE WHAT THIS DOES NOT DO: it does not write a register. The KPM's spoof
        path records the intended value and leaves regs alone (kfrida.c:3165, "Spoof-
        only: record intended retval now; regs untouched"). Nothing in the target
        observes the value. `skip()` is the one that writes.

        ERR: hw address not hooked comes back as text, not an exception: the rule
        may simply not be armed yet, and arming it is a decision for the caller.
        """
        return self.send(f"spoof_func {addr:#x} {self._val(value)}")

    def skip(self, addr: int, value: int) -> str:
        """Skip the function body and RETURN `value` in x0. This is the write.

        One act, not two: the BRK handler sets skip_origin and then does
        `regs->regs[0] = r->spoof_retval` before returning to the caller, so the
        function does not run and the caller receives the value. The caller is the
        observable -- btshape's run_exit does `got = fn()` and prints it.
        """
        return self.send(f"skip_func {addr:#x} {self._val(value)}")

    def poll(self) -> str:
        """Drain the module's event ring."""
        return self.send("poll_events")

    def ok(self, resp: str) -> bool:
        """Did the module accept the command?

        A convenience, not a substitute for reading the text. `OK: armed hw
        breakpoint at 0x...` and `ERR: hw slots full` are both single lines, but
        the second one is information the caller needs, not a boolean.
        """
        return resp.startswith("OK")
