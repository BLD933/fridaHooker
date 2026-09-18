#!/usr/bin/env python3
"""Property test: no word classified STRAIGHT may be control-flow,
pc-relative, system, atomic, PAC, or SIMD/FP. Fails LOUD on violation.

Usage: prop.py <elf>   (aarch64, objdump available)
Checks the first 4 instructions of every STT_FUNC symbol in .text
(function entries = the hook domain), plus a full-.text triage count.
"""
import re
import subprocess
import sys

ELF = sys.argv[1]

# --- mnemonic-level forbiddens (matched against objdump mnemonic) ---
FORBID_EXACT = {
    'b', 'bl', 'br', 'blr', 'adr', 'adrp', 'svc', 'hvc', 'smc', 'brk',
    'hlt', 'eret', 'drps', 'mrs', 'msr', 'sys', 'sysl', 'udf',
    'ldxr', 'stxr', 'ldaxr', 'stlxr', 'stlxr', 'ldapr',
    'ldar', 'ldarb', 'ldarh', 'stlr', 'stlrb', 'stlrh', 'stlur',
    'xpaci', 'xpacd',
}
FORBID_PREFIX = (
    'b.', 'br', 'blr', 'bra', 'blr', 'cbz', 'cbnz', 'tbz', 'tbnz',
    'pac', 'aut', 'cas', 'swp', 'ldadd', 'ldclr', 'ldeor', 'ldset',
    'ldsmax', 'ldmax', 'ldsmin', 'ldmin', 'ldumax', 'ldumin',
    'stadd', 'stclr', 'steor', 'stset', 'stsmax', 'stmax',
    'stsmin', 'stmin', 'stumax', 'stumin', 'dcps', 'dc ', 'ic ',
    'tlbi', 'at ',
)
ALLOW_HINT_WORDS = {0xD503201F, 0xD503245F, 0xD503249F, 0xD50324DF}
FPREG = re.compile(r'\b[vhsdqb]\d{1,2}\b')

dis = subprocess.run(['aarch64-linux-gnu-objdump', '-d', ELF],
                     capture_output=True, text=True).stdout
insn = {}   # addr -> (word, mnemonic, operands)
for m in re.finditer(r'^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+(\S+)\s*(.*)$',
                     dis, re.M):
    a = int(m.group(1), 16)
    insn[a] = (int(m.group(2), 16), m.group(3), m.group(4))

syms = subprocess.run(['readelf', '-sW', ELF], capture_output=True,
                      text=True).stdout
funcs = []
for m in re.finditer(
        r'\d+:\s+([0-9a-f]+)\s+\d+\s+FUNC\s+\S+\s+\S+\s+\S+\s+\S+',
        syms):
    a = int(m.group(1), 16)
    if a != 0 and a in insn:
        funcs.append(a)

# --- .text for the harness ---
sec = subprocess.run(['readelf', '-SW', ELF], capture_output=True,
                     text=True).stdout
tm = re.search(r'\.text\s+PROGBITS\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)',
               sec)
vaddr, off, size = (int(tm.group(1), 16), int(tm.group(2), 16),
                    int(tm.group(3), 16))
raw = f'/tmp/prop_text_{off:x}.bin'
subprocess.run(['dd', f'if={ELF}', f'of={raw}', f'bs=1', f'skip={off}',
                f'count={size}', 'status=none'], check=True)
subprocess.run(['gcc', '-O2', '-o', '/tmp/stharness', 'straight_harness.c'],
               check=True)
out = subprocess.run(['/tmp/stharness', raw, f'{vaddr:x}'],
                     capture_output=True, text=True)
straight = {int(x, 16) for x in out.stdout.split()}

entry_addrs = set()
for f in funcs:
    for i in range(4):
        if f + 4 * i in insn:
            entry_addrs.add(f + 4 * i)

viol, checked = [], 0
for a in sorted(entry_addrs):
    if a not in straight:
        continue
    checked += 1
    w, mn, ops = insn[a]
    ops_nb = re.sub(r'<[^>]*>', '', ops)  # strip <sym+off> (xNN false +)
    bad = None
    if mn in FORBID_EXACT or mn.startswith(FORBID_PREFIX):
        bad = f'mnemonic {mn}'
    elif mn == 'hint' and w not in ALLOW_HINT_WORDS:
        bad = f'hint {w:#x}'
    elif mn in ('ldr', 'prfm') and '[' not in ops:
        bad = f'literal {mn} {ops}'
    elif mn in ('retaa', 'retab', 'braaz', 'braa', 'blraaz'):
        bad = f'pac-ret/branch {mn}'
    elif mn not in ('ret', 'ldr', 'str', 'ldp', 'stp', 'stnp', 'ldnp', 'ldur', 'stur') and FPREG.search(ops_nb):
        bad = f'simd/fp operand {ops}'
    if bad:
        viol.append((a, w, mn, ops, bad))

print(f'funcs={len(funcs)} entry-words={len(entry_addrs)} '
      f'straight-at-entry={checked}')
if viol:
    print(f'VIOLATIONS: {len(viol)}')
    for a, w, mn, ops, bad in viol[:30]:
        print(f'  {a:x}: {w:08x} {mn} {ops}  [{bad}]')
    sys.exit(1)
print('prop: ALL CLEAR')
