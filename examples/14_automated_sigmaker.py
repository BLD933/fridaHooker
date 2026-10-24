"""Example 14: Automated Signature & Unique AOB Generator (SigMaker).

    python3 examples/14_automated_sigmaker.py

WHAT THIS IS
------------
Game patches and engine updates change function offsets across releases.
Standard 4-byte function prologues (`fd7bbda9` -> `stp x29, x30, [sp, #-0x30]!`)
match thousands of functions in large binaries, making one-instruction signatures useless.

`hooker.sigmaker` automatically:
  1. Disassembles ARM64 instructions forward from a target function.
  2. Masks volatile relocation-dependent operands (`bl`, `b`, `adrp`) with `??`.
  3. Incrementally expands candidate length until finding the shortest pattern
     that matches **EXACTLY 1 instance** in `.text`.
  4. Generates CheatEngine/IDA AOB strings, C masks, and pre-compiled regexes.
  5. Resolves the new function address reliably on future game updates!
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hooker import Device, Hook, SigMaker, Signature


def main():
    print("=== Example 14: Automated Unique AOB Pattern Generator ===\n")

    dev = Device(transport_mode="auto")
    pkg = "com.miniclip.eightballpool"
    pid = dev.pid_of(pkg)

    if pid is not None:
        print(f"[+] Attached to live target {pkg} (PID {pid})")
        hook = Hook(pkg, device=dev)
        func_addr = hook.base + 0x2c4856c
        print(f"[*] Generating shortest unique signature for {func_addr:#x}...")
        sig = hook.make_sig(func_addr)

        print("\n[+] Unique Signature Found:")
        print(f"  Pattern (AOB) : {sig.pattern}")
        print(f"  Length        : {sig.length} bytes ({sig.instruction_count} instructions)")
        print(f"  C-style mask  : {sig.c_mask}")
        print(f"  Matches       : {sig.matches} (unique!)")

        print("\n[*] Resolving signature against live .text segment:")
        resolved = hook.find_sig(sig)
        print(f"  -> Successfully resolved: {resolved:#x}")
    else:
        print("[-] Target process not running; running simulated SigMaker demo.")

        # Simulate a .text segment with multiple functions sharing a common prologue
        text = bytearray(b"\x00" * 4096)
        common_prologue = bytes.fromhex("fd7bbda9fd030091")  # stp x29, x30; mov x29, sp

        # Function 1 at 0x100: common_prologue + bl #0x1234 + ldr x0, [x19, #0x28]
        fn1 = common_prologue + bytes.fromhex("20000094601640f9")
        text[0x100 : 0x100 + len(fn1)] = fn1

        # Function 2 at 0x200 (target function): common_prologue + bl #0x5678 + add x0, x0, #0x42
        fn2 = common_prologue + bytes.fromhex("4000009400080191")
        text[0x200 : 0x200 + len(fn2)] = fn2

        sm = SigMaker()
        print("[*] Target Function at address 0x200:")
        print("    stp x29, x30, [sp, #-0x30]!  (shared prologue)")
        print("    mov x29, sp                  (shared prologue)")
        print("    bl  #0x5678                  (volatile branch target)")
        print("    add x0, x0, #0x42            (unique function logic)")

        print("\n[*] Running SigMaker to find shortest unique signature...")
        sig = sm.make_signature(0x200, text_bytes=bytes(text), text_base=0)

        print(f"\n[+] Generated Unique Signature:")
        print(f"  Pattern (AOB) : {sig.pattern}")
        print(f"  Length        : {sig.length} bytes ({sig.instruction_count} instructions)")
        print(f"  C-style Mask  : {sig.c_mask}")
        print(f"  Matches in text: {sig.matches} (unique match guaranteed!)")

        # Now simulate version 2 of the game where code was recompiled & relocated
        print("\n[*] Simulating new game update: function relocated to 0x500 with different bl offset...")
        text_v2 = bytearray(b"\x00" * 4096)
        fn2_relocated = common_prologue + bytes.fromhex("8888889400080191")
        text_v2[0x500 : 0x500 + len(fn2_relocated)] = fn2_relocated

        resolved_v2 = sm.find_signature(sig, text_bytes=bytes(text_v2), text_base=0x74000000)
        print(f"  -> Live address resolved in new version: {resolved_v2:#x} (offset 0x500)")


if __name__ == "__main__":
    main()
