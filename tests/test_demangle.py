"""Unit tests for Itanium C++ symbol demangling."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hooker.demangle import demangle
from hooker.resolver import Resolved
from hooker.symbol_resolve import SymbolResolver


def test_itanium_simple_function_demangling():
    assert demangle("_Z4add3iii") == "add3(int, int, int)"


def test_itanium_namespaced_method_demangling():
    assert demangle("_ZN7android14AndroidRuntime8startRegEP7_JNIEnv") == "android::AndroidRuntime::startReg(_JNIEnv*)"


def test_itanium_const_method_demangling():
    assert demangle("_ZNK4Node7getNameEv") == "Node::getName() const"


def test_non_mangled_strings_unmodified():
    assert demangle("plain_c_function") == "plain_c_function"
    assert demangle("main") == "main"
    assert demangle("") == ""
    assert demangle(None) is None


def test_resolved_stack_frame_integration():
    r = Resolved(name="_Z4add3iii", delta=0x10, source="ondisk")
    assert r.demangled == "add3(int, int, int)"
    assert r.label(demangle_names=True) == "add3(int, int, int)+0x10 [ondisk]"
    assert r.label(demangle_names=False) == "_Z4add3iii+0x10 [ondisk]"


def test_symbol_resolver_static_demangle():
    assert SymbolResolver.demangle("_ZN4game6Engine4stepEv") == "game::Engine::step()"
