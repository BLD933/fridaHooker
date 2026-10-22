"""Unit tests for the hooker interactive CLI launcher (hooker.__main__)."""
import os
import sys
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hooker.__main__ import main, _build_banner
from hooker.modules import Module, ModuleMap


def test_cli_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert "Interactive target debugging shell" in captured.out
    assert "--allow-main" in captured.out
    assert "--tid" in captured.out


def test_cli_missing_package():
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code != 0


def test_cli_target_not_running(capsys, monkeypatch):
    from hooker.device import Device
    monkeypatch.setattr(Device, "pid_of", lambda self, pkg: None)

    with pytest.raises(SystemExit) as exc:
        main(["com.nonexistent.app"])
    assert exc.value.code == 1
    captured = capsys.readouterr()
    assert "not running" in captured.out


def test_module_map_attribute_access_and_autocompletion():
    m1 = Module("/apex/com.android.runtime/lib64/bionic/libc.so", [(0x7000000000, 0x7000080000, True)], base=0x7000000000)
    m2 = Module("/data/app/com.example/lib/arm64/libunity.so", [(0x7100000000, 0x7100200000, True)], base=0x7100000000)
    mm = ModuleMap([m1, m2])

    # Indexing
    assert mm["libc.so"].base == 0x7000000000
    assert mm["libunity.so"].base == 0x7100000000

    # Dynamic attribute access
    assert mm.libc_so.base == 0x7000000000
    assert mm.libunity_so.base == 0x7100000000

    # __dir__ autocompletion
    attrs = dir(mm)
    assert "libc_so" in attrs
    assert "libunity_so" in attrs


def test_build_banner():
    class FakeHook:
        base = 0x7000000000

    class FakeDev:
        serial = "TEST1234"
        transport = None

    banner = _build_banner("com.example.game", "4567", FakeDev(), FakeHook(), tid=8888)
    assert "com.example.game" in banner
    assert "4567" in banner
    assert "8888" in banner
    assert "0x7000000000" in banner
    assert "hook" in banner
    assert "dev" in banner
    assert "mods" in banner
    assert "call" in banner
    assert "demangle" in banner
