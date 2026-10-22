"""Zero-dependency Itanium C++ symbol demangler for hooker.

Demangles symbols produced by g++ and clang (e.g. `_ZN...` and `_Z...`).
Primary backend uses standard library `ctypes` to invoke `__cxa_demangle` from
the host's system `libstdc++.so.6` or `libc++.so`.

Falls back gracefully to `cxxfilt` (if installed), host `c++filt`/`llvm-cxxfilt`,
or returns the raw string if un-demanglable or in plain C.
"""
import ctypes
import ctypes.util
import functools
import shutil
import subprocess

_CXA_DEMANGLE = None
_LIBC_FREE = None
_INIT_ATTEMPTED = False


def _init_cxa():
    """Locate and bind __cxa_demangle and free from standard C/C++ runtimes."""
    global _CXA_DEMANGLE, _LIBC_FREE, _INIT_ATTEMPTED
    if _INIT_ATTEMPTED:
        return _CXA_DEMANGLE, _LIBC_FREE
    _INIT_ATTEMPTED = True

    try:
        # Locate C runtime for free()
        libc_name = ctypes.util.find_library("c") or "libc.so.6"
        libc = ctypes.CDLL(libc_name)
        libc.free.argtypes = [ctypes.c_void_p]
        libc.free.restype = None

        # Locate C++ runtime for __cxa_demangle
        cpp_name = ctypes.util.find_library("stdc++") or ctypes.util.find_library("c++")
        if not cpp_name:
            # Common paths on Linux / Android host
            for candidate in ("libstdc++.so.6", "libc++.so", "libstdc++.so"):
                try:
                    cpp_lib = ctypes.CDLL(candidate)
                    if hasattr(cpp_lib, "__cxa_demangle"):
                        cpp_name = candidate
                        break
                except OSError:
                    continue

        if cpp_name:
            cpp_lib = ctypes.CDLL(cpp_name)
            cxa = cpp_lib.__cxa_demangle
            cxa.argtypes = [
                ctypes.c_char_p,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_size_t),
                ctypes.POINTER(ctypes.c_int),
            ]
            cxa.restype = ctypes.c_void_p
            _CXA_DEMANGLE = cxa
            _LIBC_FREE = libc.free
    except Exception:
        _CXA_DEMANGLE = None
        _LIBC_FREE = None

    return _CXA_DEMANGLE, _LIBC_FREE


@functools.lru_cache(maxsize=8192)
def demangle(mangled: str) -> str:
    """Demangle an Itanium C++ symbol into human-readable source form.

    Returns the original string if not mangled or if demangling fails.
    """
    if not mangled or not isinstance(mangled, str):
        return mangled

    # Fast rejection: Itanium symbols begin with '_Z' (or '?' for MSVC)
    if not mangled.startswith(("_Z", "?")):
        return mangled

    # 1. Primary backend: ctypes __cxa_demangle
    cxa, free_fn = _init_cxa()
    if cxa is not None and free_fn is not None:
        try:
            status = ctypes.c_int(0)
            raw_bytes = mangled.encode("utf-8")
            ptr = cxa(raw_bytes, None, None, ctypes.byref(status))
            if ptr and status.value == 0:
                try:
                    res = ctypes.string_at(ptr).decode("utf-8", errors="replace")
                    return res
                finally:
                    free_fn(ptr)
        except Exception:
            pass

    # 2. Fallback: cxxfilt if installed
    try:
        import cxxfilt
        return cxxfilt.demangle(mangled)
    except Exception:
        pass

    # 3. Fallback: system c++filt or llvm-cxxfilt CLI
    tool = shutil.which("c++filt") or shutil.which("llvm-cxxfilt")
    if tool:
        try:
            r = subprocess.run([tool, mangled], capture_output=True, text=True, timeout=2)
            if r.returncode == 0 and r.stdout.strip():
                return r.stdout.strip()
        except Exception:
            pass

    return mangled
