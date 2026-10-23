"""Universal Game Speedhack & Physics Clock Scaler.

Scales game engine time on demand (slow-motion aiming, fast-forward physics)
by intercepting clock_gettime and gettimeofday in .got with ZERO modifications
to .text sections.

    with hook.speed(0.2):
        # 5x slow-motion for precise cue aiming or trajectory calculation
        time.sleep(1)

    hook.set_speed(2.5) # Fast-forward physics simulation
"""
from __future__ import annotations

import os
from contextlib import contextmanager
from typing import Any


class VirtualClock:
    """Virtual clock arithmetic engine matching speedhack.c."""

    def __init__(self, speed: float = 1.0):
        self._speed = max(0.0001, float(speed))
        self._virtual_time = 0.0
        self._last_real = 0.0
        self._initialized = False

    @property
    def speed(self) -> float:
        return self._speed

    def set_speed(self, factor: float, current_real: float | None = None) -> None:
        """Update speed factor with seamless delta transition."""
        new_speed = max(0.0001, float(factor))
        if self._initialized and current_real is not None:
            delta = max(0.0, current_real - self._last_real)
            self._virtual_time += delta * self._speed
            self._last_real = current_real
        self._speed = new_speed

    def update(self, real_now: float) -> float:
        """Advance clock by real timestamp and return scaled virtual timestamp."""
        if not self._initialized:
            self._last_real = real_now
            self._virtual_time = real_now
            self._initialized = True
            return self._virtual_time

        delta = max(0.0, real_now - self._last_real)
        self._virtual_time += delta * self._speed
        self._last_real = real_now
        return self._virtual_time

    def reset(self, real_now: float | None = None) -> None:
        self.set_speed(1.0, current_real=real_now)


class SpeedHack:
    """Host controller for in-process clock scaler."""

    def __init__(self, hook: Any = None, local_so: str | None = None):
        self.hook = hook
        self.clock = VirtualClock(1.0)
        self._installed = False
        self._set_addr = None
        self._get_addr = None

        if local_so is None:
            repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            local_so = os.path.join(repo_root, "bin", "speedhack_arm64.so")
        self.local_so = local_so

    def set_speed(self, factor: float) -> None:
        """Set speed multiplier (e.g. 0.2 for 5x slow-mo, 3.0 for 3x speed)."""
        factor = max(0.001, float(factor))
        self.clock.set_speed(factor)

        if self.hook and hasattr(self.hook, "device") and self.hook.pid:
            # If injected in a live target, call native speedhack_set(factor)
            if self._set_addr:
                try:
                    self.hook.call(self._set_addr, [factor], fp=True)
                except Exception:
                    pass

    def get_speed(self) -> float:
        """Get currently configured speed factor."""
        return self.clock.speed

    @contextmanager
    def speed(self, factor: float):
        """Temporarily scale game speed during a context block."""
        old_speed = self.get_speed()
        self.set_speed(factor)
        try:
            yield self
        finally:
            self.set_speed(old_speed)
