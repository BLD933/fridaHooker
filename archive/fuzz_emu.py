#!/usr/bin/env python3
"""Differential fuzz: random/mutated words classified STRAIGHT must
disassemble (objdump oracle) to non-forbidden mnemonics. Tests the
dangerous direction (over-acceptance) independent of any corpus."""
import random
import re
import struct
import subprocess
import sys

sys.path.insert(0, '/home/bld/fridaHooker')
# reuse prop.py's tables by exec (keeps single source of truth)
_src = open('/home/bld/fridaHooker/prop.py').read()
_ns = {}
exec(_src.split("# --- .text for the harness ---")[0]
     .replace("ELF = sys.argv[1]", "ELF='x'"), _ns)
FORBID_EXACT, FORBID_PREFIX = _ns['FORBID_EXACT'], _ns['FORBID_PREFIX']
ALLOW_HINT_WORDS, FPREG = _ns['ALLOW_HINT_WORDS'], _ns['FPREG']

random.seed(0xBE5E)
corpus = [0x0B000020, 0x8B020020, 0xD10043FF, 0x910003FD, 0x52800548,
          0x93407C00, 0x1B002020, 0x9AC20820, 0xB9000FE0, 0xF94007E0,
          0xA9BF7BFD, 0xD65F03C0, 0x14000000, 0x90000000, 0x58000000,
          0xD503237F, 0xC85FFC20, 0xD53BD040, 0x3DC00000, 0x13810C20]
words = set()
while len(words) < 60000:  # uniform random
    words.add(random.getrandbits(32))
for c in corpus:  # 1-3 bit flips around known words
    for _ in range(1500):
        w = c
        for _ in range(random.randint(1, 3)):
            w ^= 1 << random.randrange(32)
        words.add(w)
words = sorted(words)

raw = '/tmp/fuzz.bin'
with open(raw, 'wb') as f:
    f.write(struct.pack(f'<{len(words)}I', *words))
subprocess.run(['gcc', '-O2', '-o', '/tmp/stharness',
                '/home/bld/fridaHooker/straight_harness.c'], check=True)
out = subprocess.run(['/tmp/stharness', raw, '0'], capture_output=True,
                     text=True)
acc_idx = {int(x, 16) // 4 for x in out.stdout.split()}
print(f'total={len(words)} accepted={len(acc_idx)}')

s = '.text\n.globl fz\nfz:\n' + ''.join(f'.inst 0x{words[i]:08x}\n'
                                         for i in sorted(acc_idx))
open('/tmp/fz.s', 'w').write(s)
subprocess.run(['aarch64-linux-gnu-gcc', '-c', '-o', '/tmp/fz.o',
                '/tmp/fz.s'], check=True)
dis = subprocess.run(['aarch64-linux-gnu-objdump', '-d', '/tmp/fz.o'],
                     capture_output=True, text=True).stdout
rows = re.findall(r'^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+(\S+)\s*(.*)$',
                  dis, re.M)
viol = 0
for a, wh, mn, ops in rows:
    ops_nb = re.sub(r'<[^>]*>', '', ops)
    bad = None
    if mn in FORBID_EXACT or mn.startswith(FORBID_PREFIX):
        bad = mn
    elif mn == 'hint' and int(wh, 16) not in ALLOW_HINT_WORDS:
        bad = 'hint'
    elif mn in ('ldr', 'prfm') and '[' not in ops:
        bad = 'literal'
    elif mn not in ('ret', 'ldr', 'str', 'ldp', 'stp', 'stnp', 'ldnp', 'ldur', 'stur') and FPREG.search(ops_nb):
        bad = f'fp:{ops}'
    if bad:
        viol += 1
        print(f'  VIOL @{a}: {wh} {mn} {ops} [{bad}]')
print(f'fuzz: {len(rows)} accepted decoded, violations={viol}')
sys.exit(1 if viol else 0)
