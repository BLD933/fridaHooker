"""Interactive Target Debugging Shell for hooker (python -m hooker <package>).

Launches an interactive IPython, Ptpython, or readline-enabled REPL connected
directly to the target process with pre-bound inspection objects:
  - hook     : Hook instance (hook.watch, hook.read_float_regs, ...)
  - dev      : Device instance (dev.sh, dev.transport, ...)
  - mem      : Memory instance (mem.read_u32, mem.read_ptr, ...)
  - mods     : ModuleMap with autocompletable module bases (mods.libc_so, ...)
  - watch    : Watch instance (watch.trap, watch.read_fpsimd, ...)
  - call     : Call instance (call.call, call.load_so, ...)
  - demangle : C++ Itanium symbol demangler helper
"""
import argparse
import sys

from .call import Call
from .demangle import demangle
from .device import Device
from .hook import Hook
from .memory import Memory
from .rtti import dump_vtable, inspect_object
from .scanner import MemoryScanner
from .watch import Watch


def _build_banner(package: str, pid: str, dev: Device, hook: Hook, tid: int | None) -> str:
    transport_name = type(getattr(dev, "transport", None)).__name__ if hasattr(dev, "transport") else "Adb"
    base = None
    try:
        base = hook.base
    except Exception:
        pass
    base_str = f"{base:#x}" if base else "(unresolved)"

    lines = [
        "=" * 64,
        "  HOOKER INTERACTIVE TARGET SHELL",
        "=" * 64,
        f"  Target Package : {package}",
        f"  Target PID     : {pid}",
        f"  Worker TID     : {tid or '(none - defaults to pid)'}",
        f"  Engine Base    : {base_str}",
        f"  Transport      : {transport_name} (device: {dev.serial or 'default'})",
        "",
        "  Pre-bound interactive variables:",
        "    - hook     : Hook instance (watch, read_float_regs, find_function)",
        "    - dev      : Device instance (sh, transport)",
        "    - mem      : Memory instance (read_u32, read_ptr, write_mem)",
        "    - mods     : ModuleMap (mods['libc.so'], mods.libc_so.base)",
        "    - watch    : Watch instance (trap, sample, read_fpsimd)",
        "    - call     : Call instance (call, load_so)",
        "    - scanner  : MemoryScanner (scanner.first(), scanner.next('decreased'))",
        "    - demangle : Itanium C++ demangler: demangle('_ZN...')",
        "    - dump_vtable : dump_vtable(vtable_addr) -> VTableInfo & RTTI",
        "    - inspect_object : inspect_object(obj_addr) -> ObjectLayout & StructView",
        "    - find_pointer_chain : hook.find_pointer_chain(target_addr, max_depth=3)",
        "    - watch_struct : hook.watch_struct(addr, size=0x80) -> StructWatcher",
        "    - trace_function : hook.trace_function(addr, max_hits=5) -> FunctionTracer",
        "    - set_speed : hook.set_speed(factor) -> adjust physics clock scale",
        "    - make_sig : hook.make_sig(addr) -> shortest unique AOB signature",
        "    - find_sig : hook.find_sig(sig) -> locate signature in memory",
        "=" * 64,
    ]
    return "\n".join(lines)


def _try_ipython(scope: dict, banner: str) -> bool:
    """Launch IPython shell if available, avoiding local profile.py shadowing."""
    orig_sys_path = list(sys.path)
    # Temporarily remove local directory from sys.path to let stdlib cProfile load
    sys.path = [p for p in sys.path if p not in ("", ".")]
    try:
        import IPython
        from traitlets.config import Config

        c = Config()
        c.TerminalInteractiveShell.banner2 = banner + "\n"
        c.TerminalInteractiveShell.confirm_exit = False
        IPython.start_ipython(argv=[], user_ns=scope, config=c)
        return True
    except Exception:
        return False
    finally:
        sys.path = orig_sys_path


def _try_ptpython(scope: dict, banner: str) -> bool:
    """Launch ptpython if available."""
    try:
        from ptpython.repl import embed

        print(banner)
        embed(globals=scope, locals=scope)
        return True
    except Exception:
        return False


def _fallback_console(scope: dict, banner: str) -> None:
    """Standard Python interactive console with tab completion."""
    try:
        import readline
        import rlcompleter

        readline.set_completer(rlcompleter.Completer(scope).complete)
        readline.parse_and_bind("tab: complete")
    except Exception:
        pass
    print(banner)
    import code

    code.interact(banner="", local=scope)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m hooker",
        description="Interactive target debugging shell for Android native processes.",
    )
    parser.add_argument(
        "package",
        help="Target package name or process name (e.g. com.example.game or game_engine)",
    )
    parser.add_argument(
        "-s", "--serial",
        default=None,
        help="Specific device serial (optional if only one device is connected)",
    )
    parser.add_argument(
        "--tid",
        type=int,
        default=None,
        help="Specific worker thread ID to bind to (e.g. physics or render thread)",
    )
    parser.add_argument(
        "--allow-main",
        action="store_true",
        help="Allow function calls and ptrace single-stepping on main UI thread (bypasses ANR guard)",
    )
    parser.add_argument(
        "--legacy-adb",
        action="store_true",
        help="Force legacy AdbTransport over su -c instead of Unix socket hookerd",
    )

    args = parser.parse_args(argv)

    dev = Device(
        serial=args.serial,
        transport_mode="adb" if args.legacy_adb else "auto",
        check_device=False,
    )
    pid = dev.pid_of(args.package)
    if not pid:
        print(f"Error: Target '{args.package}' is not running on device {dev.serial or 'default'}.")
        sys.exit(1)

    hook = Hook(args.package, serial=args.serial, device=dev)
    if args.tid is not None:
        hook.tid = args.tid

    mem = hook.memory
    mods = hook.modules
    watch = hook._watcher
    call = Call(dev, pid=int(pid), tid=args.tid, allow_main=args.allow_main)

    scope = {
        "hook": hook,
        "dev": dev,
        "mem": mem,
        "mods": mods,
        "watch": watch,
        "call": call,
        "scanner": hook.scanner(),
        "demangle": demangle,
        "dump_vtable": lambda addr, **kw: dump_vtable(mem, addr, **kw),
        "inspect_object": lambda addr, **kw: inspect_object(mem, addr, **kw),
        "find_pointer_chain": hook.find_pointer_chain,
        "watch_struct": hook.watch_struct,
        "trace_function": hook.trace_function,
        "set_speed": hook.set_speed,
        "get_speed": hook.get_speed,
        "speed": hook.speed,
        "make_sig": hook.make_sig,
        "find_sig": hook.find_sig,
        "Device": Device,
        "Hook": Hook,
        "Call": Call,
        "Watch": Watch,
        "Memory": Memory,
        "MemoryScanner": MemoryScanner,
    }

    banner = _build_banner(args.package, str(pid), dev, hook, args.tid)

    if _try_ipython(scope, banner):
        return
    if _try_ptpython(scope, banner):
        return
    _fallback_console(scope, banner)


if __name__ == "__main__":
    main()
