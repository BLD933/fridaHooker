"""Typed struct decoding, and the ABI rules for reading one at a trap.

A trap prints raw registers. `x1=0x7f1a2b3c40` is a pointer, and a pointer is not an
answer. Frida prints `args[0]` and `args[1]` as typed values, and closing that gap is
what turns "here is a number" into "here is the shot, its timestep, and whether the ball
is moving".

WHY FIELDS ARE NAMED AND NOT INFERRED. The ball struct is 0x180 bytes with real gaps, so
"read 0x180 and call it a struct" would report the neighbours of the ball as its fields --
and every one of those numbers would look plausible. Every offset here was measured
(docs/CONSOLIDATED.md section 3, by diffing a struct while a ball was in flight) and each
one is written down explicitly.

THE VALIDATOR IS THE POINT, NOT A NICETY. `+0x10` holds the table halfwidth, 136.0 for
every ball on this table. That is what distinguishes a real ball pointer from a wrong
pointer that happens to be mapped -- and a wrong-but-mapped pointer is exactly the shape
of failure this project keeps paying for. So `decode()` refuses to return fields for a
struct that fails validation; it returns the reason instead. A decoded struct is a claim,
and the claim carries its own evidence.

THE ABI, AND WHY THE CALLER MUST SAY WHAT KIND OF SITE IT IS ARMING. AAPCS64 passes
integers and pointers in x0-x7 and floats in s0-d7. At a function ENTRY those hold the
incoming arguments. Mid-function, some have already been overwritten by the prologue or
the body -- so decoding x0 at an arbitrary instruction is reading whatever that
instruction happened to put there. `ArgSpec.at_entry` versus `at_site` records which claim
is being made, because the difference is invisible in the output and decides whether the
numbers mean anything.
"""
import struct as _s

# Value types a field may hold. Deliberately short: these are the ones the ball struct and
# the shot object actually use, and a wider set means more ways to misread a pointer as a
# number.
TYPES = ("f64", "f32", "u64", "u32", "u8", "i32", "i64", "ptr")

_WIDTH = {"f64": 8, "u64": 8, "i64": 8, "ptr": 8,
          "f32": 4, "u32": 4, "i32": 4, "u8": 1}

_FMT = {"f64": "<d", "f32": "<f", "u64": "<Q", "i64": "<q", "ptr": "<Q",
        "u32": "<I", "i32": "<i", "u8": "<B"}


# WHY NO FLOAT REGISTERS
# ---------------------
# The obvious way to change a ball's velocity would be to write d8 in a register at the
# physics trap. That is not available here, and it is worth recording WHY, because the
# reason is not "the kernel forbids it" -- it is that there is nothing to write.
#
#   struct pt_regs is u64 regs[31]; u64 sp; u64 pc; u64 pstate;
#   perf_reg_value() returns regs->regs[idx] and caps idx at PERF_REG_ARM64_MAX (33).
#
# There is no v0..v31 in that struct. perf's register SAMPLING has no FP path because
# the registers are not in the frame it is handed. A write to regs->regs[n] lands in the
# physical register; there is no equivalent store for d0.
#
# THE REACHABLE PATH, AND ITS TRAP. The live FP state is
# current->thread.uw.fpsimd_state.vregs[], so writing THAT is possible. It is also a
# trap, of the exact kind this file exists to warn about: unless the kernel knows the
# hardware registers are stale, it will not reload vregs[] on return from the exception,
# and the thread resumes with whatever was physically in d0. So an edit to vregs[] is a
# correct-looking store into a struct nobody reads -- no error, no effect.
# The state must be flushed first (TIF_FOREIGN_FPSTATE, or the equivalent save/restore).
#
# API NAMES DIFFER BY VERSION. 4.19 declares fpsimd_save_state/fpsimd_load_state.
# fpsimd_restore_current_state and fpsimd_update_current_state are LATER additions, so a
# 5.x recipe does not build here. That is a loud failure, which is the good kind.
#
# NONE OF THIS IS NEEDED. Position and velocity are doubles at ball+0x20 and ball+0x30,
# in MEMORY, and Memory reads them. The register machinery is for corrupting a shot,
# not observing one.


def _device_type(t: str) -> str:
    """The chase type the DEVICE understands, for a struct field's type.

    The device's chase reads u8/u32/u64/f32/f64 and has no signed variant, so a signed
    field is read unsigned and signed HERE, on the way back. Not a compromise: state is 1
    or 4 and ball_id is 0..15, so neither is ever large enough for the sign bit to matter,
    and adding a signed format to the device would be a second thing to keep in step.
    """
    return {"i32": "u32", "i64": "u64"}.get(t, t)


class Field:
    """One named field at one offset. Validated at construction."""

    __slots__ = ("off", "type", "name")

    def __init__(self, off: int, type: str, name: str = None):
        if type not in TYPES:
            raise ValueError(f"field type must be one of {TYPES}; got {type!r}")
        if not isinstance(off, int) or off < 0:
            raise ValueError(f"field offset must be a non-negative int; got {off!r}")
        self.off = off
        self.type = type
        self.name = name or f"f{off:#x}"

    @property
    def width(self) -> int:
        return _WIDTH[self.type]

    def decode(self, buf: bytes):
        """Read this field out of a buffer, or None if the buffer is too short."""
        if len(buf) < self.off + self.width:
            return None
        return _s.unpack_from(_FMT[self.type], buf, self.off)[0]

    def __get__(self, instance, owner=None):
        if instance is None:
            return self
        if hasattr(instance, "_get_field"):
            return instance._get_field(self.name)
        return self

    def __set__(self, instance, value):
        if hasattr(instance, "_set_field"):
            instance._set_field(self.name, value)
        else:
            raise AttributeError(f"cannot set field {self.name!r} on {instance!r}")

    def __repr__(self):
        return f"Field({self.off:#x}, {self.type!r}, {self.name!r})"


class Struct:
    """A named struct: its size, its fields, and what makes one of them valid."""

    def __init__(self, name: str, size: int, fields, validator=None,
                 doc: str = ""):
        self.name = name
        self.size = size
        self.fields = [f if isinstance(f, Field) else Field(*f) for f in fields]
        if not self.fields:
            raise ValueError(f"{name} needs at least one field")
        self.validator = validator
        self.doc = doc

    def spec(self) -> str:
        """Render for the device chase command: `off=type` pairs, in offset order.

        Sorted by offset so the device reads them in address order -- which also means the
        output order matches the struct, and a field that moved shows up as a reordering
        rather than as a silently shifted decode.

        THE TYPES ARE THE DEVICE'S, NOT THE STRUCT'S. The device's chase parser knows
        exactly five type names -- u8, u32, u64, f32, f64 -- and `parse_chase` ABANDONS
        THE WHOLE SPEC on anything else. So a signed field has to be rendered as its
        unsigned counterpart here, which is what `_device_type` does. Rendering the raw
        type put "i32" in the spec for the ball's state and ball_index, and the device
        threw away the entire chase -- not just those two fields -- so nothing was read
        at all.
        """
        return ",".join(f"{f.off:#x}={_device_type(f.type)}"
                        for f in sorted(self.fields, key=lambda x: x.off))

    def decode(self, buf: bytes, run_validator: bool = True) -> dict:
        """Decode a buffer into {name: value}.

        Returns {"ok": False, "why": ...} rather than a half-decoded dict when the
        validator fails. A partial decode is the dangerous case: every field in it is
        individually plausible and the whole is wrong.
        """
        if len(buf) < self.size:
            return {"ok": False,
                    "why": f"only {len(buf):#x} of {self.size:#x} bytes available"}
        got = {}
        for f in self.fields:
            v = f.decode(buf)
            if v is not None:
                got[f.name] = v
        if run_validator and self.validator is not None:
            problem = self.validator(got)
            if problem:
                return {"ok": False, "why": problem}
        return {"ok": True, "fields": got}

    def at(self, mem, addr: int, pid=None) -> "StructView":
        """Bind this struct schema to a memory address, returning an interactive StructView."""
        return StructView(self, mem, addr, pid=pid)

    def __repr__(self):
        return f"<Struct {self.name} {self.size:#x} {len(self.fields)} fields>"


def U8(off: int, name: str = None) -> Field: return Field(off, "u8", name)
def U32(off: int, name: str = None) -> Field: return Field(off, "u32", name)
def U64(off: int, name: str = None) -> Field: return Field(off, "u64", name)
def I32(off: int, name: str = None) -> Field: return Field(off, "i32", name)
def I64(off: int, name: str = None) -> Field: return Field(off, "i64", name)
def F32(off: int, name: str = None) -> Field: return Field(off, "f32", name)
def F64(off: int, name: str = None) -> Field: return Field(off, "f64", name)
def Ptr(off: int, name: str = None) -> Field: return Field(off, "ptr", name)


class StructView:
    """Live interactive view of a struct bound to target process memory.

    Provides high-performance batch-read decoding, attribute access, in-place writes
    back to target memory, and pretty tabular inspection in the REPL.

    Usage:
        view = StructView(BALL, mem, addr)
        # or:
        view = BALL.at(mem, addr)
        print(view.pos_x, view.pos_y)
        view.pos_x = 250.0  # writes back to mem automatically
        print(view)         # dumps formatted field table

    Declarative subclass usage:
        class Player(StructView):
            id = U32(0x00)
            pos_x = F64(0x18)
            pos_y = F64(0x20)
        p = Player.at(mem, addr)
    """

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        fields = []
        for k, v in list(cls.__dict__.items()):
            if isinstance(v, Field):
                if v.name == f"f{v.off:#x}":
                    v.name = k
                fields.append(v)
        if fields:
            size = getattr(cls, "size", max(f.off + f.width for f in fields))
            cls._declared_struct = Struct(cls.__name__, size, fields)

    @classmethod
    def at(cls, mem, addr: int, pid=None) -> "StructView":
        struct = getattr(cls, "_declared_struct", None)
        if struct is None:
            raise TypeError(f"{cls.__name__} has no declared fields")
        return cls(struct, mem, addr, pid=pid)

    def __init__(self, struct: Struct, mem, addr: int, pid=None):
        self._struct = struct
        self._mem = mem
        self._addr = addr
        self._pid = pid
        self._fields_by_name = {f.name: f for f in struct.fields}
        self._cache = {}
        self._ok = False
        self._why = ""
        self.refresh()

    @property
    def addr(self) -> int:
        return self._addr

    @property
    def struct(self) -> Struct:
        return self._struct

    def refresh(self) -> "StructView":
        """Read the full struct span from memory in ONE single round-trip."""
        buf = self._mem.read(self._addr, self._struct.size, pid=self._pid)
        if buf is None:
            self._cache = {}
            self._ok = False
            self._why = f"address {self._addr:#x} unmapped or unreadable"
            return self
        decoded = self._struct.decode(buf)
        self._ok = decoded.get("ok", False)
        self._why = decoded.get("why", "")
        self._cache = decoded.get("fields", {})
        return self

    def _get_field(self, name: str):
        if not self._ok:
            raise AttributeError(f"StructView at {self._addr:#x} invalid: {self._why}")
        return self._cache.get(name)

    def _set_field(self, name: str, value):
        f = self._fields_by_name[name]
        raw = _s.pack(_FMT[f.type], value)
        self._mem.write(self._addr + f.off, raw, pid=self._pid)
        self._cache[name] = value

    def __getattr__(self, name: str):
        if name.startswith("_"):
            return super().__getattribute__(name)
        if name in self._fields_by_name:
            return self._get_field(name)
        return super().__getattribute__(name)

    def __setattr__(self, name: str, value):
        if name.startswith("_"):
            super().__setattr__(name, value)
            return
        if hasattr(self, "_fields_by_name") and name in self._fields_by_name:
            self._set_field(name, value)
            return
        super().__setattr__(name, value)

    def __getitem__(self, item: str):
        return getattr(self, item)

    def __setitem__(self, item: str, value):
        setattr(self, item, value)

    def __repr__(self) -> str:
        status = "VALID" if self._ok else f"INVALID ({self._why})"
        lines = [f"<{self._struct.name} @ {self._addr:#x} [{status}]>"]
        for f in sorted(self._struct.fields, key=lambda x: x.off):
            val = self._cache.get(f.name)
            val_str = f"{val:#x}" if isinstance(val, int) and f.type in ("u64", "ptr") else repr(val)
            lines.append(f"  +{f.off:#04x} {f.name:<16} ({f.type}): {val_str}")
        return "\n".join(lines)


# ---------------------------------------------------------------- the ball

def _ball_validator(got: dict) -> str or None:
    """Is this really a ball?

    The halfwidth is the discriminator: 136.0 on this table, for every ball. Everything
    else in the struct is a plausible float whether or not the pointer is right, which is
    precisely why one field has to be the test.
    """
    hw = got.get("halfwidth")
    if hw is None:
        return "halfwidth (+0x10) was not readable, so this is not a confirmed ball"
    # 0.05, not 0.5. 136.0 is exactly representable, so a stored value reads back
    # bit-identical and the tolerance only has to absorb a build that computes the
    # halfwidth rather than storing a literal. At 0.5 a halfwidth of 135.6 passed,
    # and this field is the ONLY thing standing between a wrong pointer and a struct
    # that decodes to plausible positions and velocities -- so a loose gate here
    # makes every other field untrustworthy at once.
    #
    # THE COMPARISON IS `not (x <= tol)`, NOT `x > tol`. A NaN halfwidth is exactly the
    # case where the pointer is wrong, and `abs(nan - 136.0) > 0.05` is False -- so the
    # NaN passed the one gate this validator has, and every other field of a struct
    # that was not a ball became untrustworthy at once. `not (nan <= 0.05)` is True, so
    # a NaN is rejected.
    if not (abs(hw - 136.0) <= 0.05):
        return (f"halfwidth reads {hw!r}, not ~136.0 -- this is not a ball struct. "
                f"The pointer is wrong, or the layout does not match this build.")
    st = got.get("state")
    # 1 = resting on the table, 2 = MOVING, 4 = parked (potted). 2 is a real state of
    # a real ball -- LIVE-PHYSICS.md: "state == 2 means moving, state == 1 resting -- the
    # integrator branches on both" -- and a ball caught in flight is the one worth
    # catching. Rejecting it reported "wrong struct or build", which sent the reader
    # looking for an offset mismatch instead of at the state value they were reading.
    if st is not None and st not in (1, 2, 4):
        return (f"state reads {st}, not 1 (resting), 2 (moving) or 4 (parked) -- "
                f"wrong struct or build")
    return None


BALL = Struct(
    "ball", 0x180,
    [
        Field(0x10, "f64", "halfwidth"),     # 136.0 -- the validator
        Field(0x18, "u64", "instance"),      # the ball's engine instance -- SEE BELOW
        # `instance` is the ball's per-ball ENGINE OBJECT, and it is the field
        # that decides whether a clone is safe.  Its first word is a CLASS
        # pointer shared by all sixteen balls; the instance itself is per-ball.
        #
        # The engine free()s that instance when it takes the ball out of play.
        # A freed instance is a recycled glibc chunk whose first word is the
        # free-chunk poison, so the class pointer reads as NULL -- and the
        # physics step then calls through it and faults.  That is the
        # MCRenderer SIGSEGV of 2026-10-20, and it is why the clone (which
        # copies the instance POINTER) must never be built from a rack whose
        # instances have been released.  See CRASH-LOCATED.md.
        Field(0x20, "f64", "pos_x"),
        Field(0x28, "f64", "pos_y"),
        Field(0x30, "f64", "vel_x"),
        Field(0x38, "f64", "vel_y"),
        Field(0x40, "f64", "radius"),       # 3.800
        # SPIN IS A 3-VECTOR, not a scalar.  This was declared as ONE f64 at +0x48
        # and that was WRONG -- the engine's own accessor reads three:
        #
        #     spin          impl 0x2c49934   ldur q0,[x0,#0x48]  +  ldr d1,[x0,#0x58]
        #     setSpin:      impl 0x2c49918   str d0,[x0,#0x48]  #0x50  #0x58
        #
        # so the field is +0x48, +0x50, +0x58, and only the first was ever named.
        # See SELECTORS.md for the getters and the controls that prove them.
        Field(0x48, "f64", "spin_x"),
        Field(0x50, "f64", "spin_y"),
        Field(0x58, "f64", "spin_z"),
        Field(0x60, "f64", "mass"),
        Field(0x70, "f64", "path_len"),
        # BUILD 4064 MOVED THESE +8.  On build 4035 state was 0xA4 and ball_index
        # 0xA8; on 56.34.0/4064 a live 16-ball rack reads state at 0xAC and
        # ball_index at 0xB0, with the ball's own group type at 0xA8 (0 cue,
        # 1 solids, 2 stripes, 4 the eight).  Everything above this point --
        # halfwidth 0x10, pos 0x20, vel 0x30, spin 0x48, mass 0x60 -- did NOT
        # move, so the shift is confined to the tail of the struct.
        #
        # Re-verified on the new build by the same two tests as before:
        #   ordered  : 16 slots read 0..15 in slot order
        #   stable   : values unchanged across captures
        Field(0xA8, "i32", "group"),         # 0 cue, 1 solids, 2 stripes, 4 eight
        Field(0xAC, "i32", "state"),         # 1 on-table, 4 parked -- VALIDATED
        # VERIFIED 2026-10-18, read-only against a live rack. Both halves of the test
        # this field was waiting for now pass:
        #
        #   ordered  : across a 16-ball rack the values run 0..15 in array-slot order,
        #               strictly increasing by one, 16 distinct values of 16.
        #   stable   : all 16 kept the same value across three captures taken seconds
        #               apart, and all 16 slots held the same struct, so the value is an
        #               identity and not a per-frame counter.
        #
        # So it is the per-slot ball index, and it is what selects "the cue" (index 0 at
        # (-63.5, 0)) rather than a position that could also describe a resting object
        # ball. It is an INDEX, not an identity that survives a rerack -- a fresh rack
        # renumbers it -- so a caller caching this across a shot is relying on something
        # it is not.
        Field(0xB0, "i32", "ball_index"),    # VERIFIED: ordered per slot, stable per ball
    ],
    validator=_ball_validator,
    doc="measured by diffing a struct while a ball was in flight; see "
        "docs/CONSOLIDATED.md section 3. The halfwidth validator is what makes a wrong "
        "pointer visible rather than merely wrong.",
)


# ---------------------------------------------------------------- arguments

class ArgSpec:
    """How the incoming arguments sit in the registers at a given site.

    `at_entry` is the strong claim -- a trap at a function's first instruction, where
    x0-x7 and s0-s7 are whatever the caller passed. `at_site` is the weak one, and it is
    the default because arming mid-function is the common case here: `find_step_and_fetch`
    returns an instruction in the body, not the entry.

    The distinction is not visible in any output, which is exactly why it is recorded.
    """

    __slots__ = ("struct", "arg_reg", "site", "args")

    def __init__(self, struct: Struct, arg_reg: str = "x1", site: str = "site",
                 args: int = 2):
        self.struct = struct
        self.arg_reg = arg_reg
        self.site = site
        self.args = args

    def chase(self) -> str:
        """The device-side spec: chase `arg_reg` for the struct's fields."""
        return f"{self.arg_reg}:{self.struct.spec()}"

    def to_chase(self):
        """The equivalent Chase, so `chase=` accepts an ArgSpec directly.

        An ArgSpec knows both halves -- which register holds the pointer and what it
        points at -- so making a caller assemble a Chase by hand and pass the struct
        separately invites the two to disagree about which register was decoded.
        """
        from .watch import Chase
        return Chase(self.arg_reg,
                     [(f.off, _device_type(f.type)) for f in self.struct.fields])

    def describe(self) -> str:
        how = ("at a function ENTRY, so these are the caller's arguments"
               if self.site == "entry"
               else "mid-function, so only registers the prologue has not yet "
                    "overwritten are the caller's arguments")
        return f"{self.struct.name} from {self.arg_reg}, {how}"


def ball_at(x_reg: str = "x1", site: str = "site") -> ArgSpec:
    """The common case: x1 is the ball, decoded in the trap window.

    `x1` is the ball because `IntegrateBall` takes the ball struct in x1 -- verified by
    the halfwidth validator reading 136.0 there, not by reading the signature, which is
    exactly the standard `docs/CONSOLIDATED.md` section 4 records for it.
    """
    return ArgSpec(BALL, arg_reg=x_reg, site=site)